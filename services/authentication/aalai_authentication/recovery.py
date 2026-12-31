"""Account recovery, for a person who lost their second factor (a TOTP, or a passkey): what proves them, and the
limits around it.

Recovery restores sign-in and nothing else: it signs out every session of the identity and starts
one with amr ``["recovery"]``, never ``mfa``, which may then replace the lost factor
(``factors``). It never touches vault data. Either of two things proves the person:

- A second channel. An MFA token (``mfa``) proves the first: a right code sent to one of the
  identity's identifiers, which its record names by blind index. It is the token of a sign-in that
  asked for a TOTP, or the recovery-only one beside the session of a sign-in by a code for someone
  holding a passkey but no TOTP. A code sent for ``recovery``
  with that token is bound to it (the OTP's purpose names the token's challenge), and recovers the
  account only if it was sent to a *different* verified identifier of the same identity. One
  channel alone, as a SIM swap gives, never passes TOTP.
- A recovery code, with any identifier of the account. It is spent once, by the conditional
  update ``mfa.RecoveryCodes.use`` makes, in the transaction that starts the new session: of
  requests racing with one code, one recovers. For an identifier nobody holds (or an account that
  cannot sign in), the code is compared all the same, against no one's codes (``NOBODY``), so
  neither the time nor the answer says whether an account exists.

Every failure answers alike: 401 ``recovery_failed``, one body. Failures are counted in fixed
windows aligned to the clock, per identifier (by the blind index ``otp.OtpStore.index`` gives; for
the second channel, the first factor's, as its MFA token names it) from one client IP, and per
client IP (blind-indexed with the same key): 5 in an hour lock that IP out of that identifier's
recovery for an hour, and 10 lock the IP out of all recovery for an hour. While a lock holds, an
attempt gets 429 ``recovery_locked`` (with Retry-After) before anything is compared, sent or spent;
after it, the count starts again from zero. The failures for one identifier from every IP never
lock it, so nobody can lock its owner out: the 5th in an hour raises ``security.detected``
``recovery_failures`` (medium), once that hour.

Without the KV no recovery starts and no count or lock is skipped: 503
``recovery_store_unavailable``. Identifiers, codes and IPs never reach logs, events, audit records,
error messages or KV keys.
"""
from __future__ import annotations

from typing import Callable

from sqlalchemy import text

from aalai_common.errors import AalaiError, RateLimited
from aalai_common.ids import is_valid_id
from aalai_common.keys import blind_index
from aalai_common.kv import KV
from aalai_common.tokens import SessionRevocations
from aalai_common.uow import UoW

from .mfa import MfaChallenge
from .otp import FailClosedKV, _held, _hold, _window
from .sessions import revoke_session

RECOVERY_PURPOSE = "recovery"
REVOKE_REASON = "account_recovery"
FAILURES_PER_CLIENT = 5  # for one identifier from one client IP, in an hour: then that IP is locked out of it
FAILURES_PER_IP = 10  # from one client IP, in an hour: then it is locked out of all recovery
ALARM_AFTER = 5  # for one identifier from every IP, in an hour: an alarm, never a lock
WINDOW_S = 3600
LOCK_S = 3600
NOBODY = "usr_00000000000000000000000000"  # whose recovery codes a code is compared with when nobody's are
RECOVERED = {"kind": "account_recovered", "severity": "high"}
FAILURES_ALARM = {"kind": "recovery_failures", "severity": "medium"}
OTP_ALARM = {"kind": "otp_lockout", "severity": "medium"}


class RecoveryKV(FailClosedKV):
    """The KV the recovery limits live in. Not reaching it is 503: no recovery starts."""

    store = "recovery store"
    code, message = "recovery_store_unavailable", "Account recovery cannot be handled right now"


class RecoveryRefused(AalaiError):
    """A refused recovery. ``alarms``: the ``security.detected`` events it raises (they name nobody)."""

    def __init__(self, code: str, message: str, *, details: dict | None = None, alarms: list[dict] | None = None):
        super().__init__(code, message, details=details)
        self.alarms = list(alarms or [])


class RecoveryFailed(RecoveryRefused):
    """Any failed recovery, whatever failed: every one answers with the same body."""

    default_status = 401

    def __init__(self, *, alarms: list[dict] | None = None):
        super().__init__("recovery_failed", "The account could not be recovered with these details", alarms=alarms)


class RecoveryLocked(RecoveryRefused, RateLimited):
    """Too many failed recoveries from this client IP, for this identifier or for any: 429, with Retry-After."""

    default_status = 429

    def __init__(self, retry_after: int):
        super().__init__("recovery_locked", "Too many failed recoveries; try again later",
                         details={"retry_after": retry_after})


def bound_purpose(challenge: MfaChallenge) -> str:
    """The purpose a code sent for recovery is kept under: it is verified with this MFA token's challenge only."""
    return f"{RECOVERY_PURPOSE}:{challenge.challenge_id}"


class RecoveryLimits:
    """The failures counted for recovery, and the locks they set.

    ``index`` arguments are blind indexes of identifiers (``otp.OtpStore.index``), or ``None`` when
    a failure names none (an MFA token that has ended); IPs are kept as blind indexes too.
    """

    def __init__(self, kv: KV, index_key: bytes, clock: Callable[[], float]):
        self.kv = RecoveryKV(kv)
        self.index_key = index_key
        self.clock = clock

    def _client(self, ip: str | None) -> str:
        return blind_index(self.index_key, f"ip:{ip or 'unknown'}")

    def check(self, index: str | None, ip: str | None) -> None:
        """429 ``RecoveryLocked`` while this IP is locked out of all recovery, or of the identifier's."""
        now, client = self.clock(), self._client(ip)
        wait = _held(self.kv, f"recovery-ip:{client}:lock", now)
        if index is not None:
            wait = max(wait, _held(self.kv, f"recovery:{index}:ip:{client}:lock", now))
        if wait:
            raise RecoveryLocked(wait)

    def failed(self, index: str | None, ip: str | None, *, alarms: list[dict] | None = None) -> RecoveryFailed:
        """Count a failure for the identifier from this IP: the refusal to answer it with.

        The failure that makes a limit locks the IP out from the next attempt on. ``alarms`` are
        other alarms the failure raises; the identifier's own is added when this failure makes it.
        """
        now, client = self.clock(), self._client(ip)
        window, _ = _window(now, WINDOW_S)
        alarms = list(alarms or [])
        self._count(f"recovery-ip:{client}", FAILURES_PER_IP, window, now)
        if index is not None:
            # Every IP together only raises the alarm, once a window: locking the identifier itself
            # would let anyone lock its owner out of recovery.
            if self.kv.incr(f"recovery:{index}:failures:{window}", WINDOW_S + 1) == ALARM_AFTER:
                alarms.append(FAILURES_ALARM)
            self._count(f"recovery:{index}:ip:{client}", FAILURES_PER_CLIENT, window, now)
        return RecoveryFailed(alarms=alarms)

    def _count(self, key: str, limit: int, window: int, now: float) -> None:
        if self.kv.incr(f"{key}:failures:{window}", WINDOW_S + 1) < limit:
            return
        _hold(self.kv, f"{key}:lock", LOCK_S, now)
        # Counted afresh after a lock, so one more failure once it is over does not lock again.
        self.kv.delete(f"{key}:failures:{window}")


def recoverable(held: dict | None) -> str | None:
    """The AALAI ID of a person identity says holds an identifier, if their account may sign in."""
    if held is None or held["status"] != "active" or not is_valid_id(held["identity_id"], "usr"):
        return None
    return held["identity_id"]


def second_channel(challenge: MfaChallenge, index: str, held: dict | None) -> bool:
    """Whether a code's destination (blind index ``index``, held by ``held`` as identity says) is a second
    channel of the challenge's account: another of its verified identifiers than the first factor."""
    return (challenge.first_factor is not None and index != challenge.first_factor
            and recoverable(held) == challenge.identity_id)


def sign_out_everywhere(uow: UoW, revocations: SessionRevocations, identity_id: str, *, keep: str) -> None:
    """Revoke every session of the identity but ``keep`` (the one recovery began): each in the shared
    revocation store first (503 if it cannot be written), then in the database, and audited."""
    session_ids = uow.conn.execute(text(
        "select id from sessions where identity_id = :identity_id and revoked_at is null and id <> :keep"
        " order by id"), {"identity_id": identity_id, "keep": keep}).scalars().all()
    for session_id in session_ids:
        if revoke_session(uow, revocations, session_id, REVOKE_REASON):
            uow.audit("auth.session.revoked", resource_type="session", resource_id=session_id,
                      details={"reason": REVOKE_REASON})
