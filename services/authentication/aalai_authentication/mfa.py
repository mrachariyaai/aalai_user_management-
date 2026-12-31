"""The MFA step of a sign-in, and recovery codes.

An MFA token is 32 random bytes, base64url, given only to someone who has just proved a first
factor for an identity with a TOTP in use. The KV keeps its record for 300 s under the token's
SHA-256, never the token: the identity, the first factor's method and ``amr``, the blind index of
the destination the first factor proved (``otp.OtpStore.index``: account recovery asks for a
different one), the refresh delivery its request asked for, its ``methods``, and its device,
encrypted (``aad`` = that hash) since a device token may be in it. Each record has its own ``mfc_``
id, which records name instead of the token.

``methods`` say how the token may be used. ``MFA_METHODS`` (``totp``, ``recovery_code``) complete
the sign-in at ``/v1/auth/mfa/verify``; every MFA token also recovers the account through a second
channel (``api_recovery``). A token with ``RECOVERY_ONLY`` (``recovery``) does that and nothing
else: it is given beside the session of a sign-in by a code for someone who holds a second factor
but no TOTP (a passkey), so that a person who lost their passkey can still recover the account and
replace it. The MFA step refuses it as ``invalid_mfa_token``, before anything is counted.

A token may be tried five times, counted by an atomic increment apart from its record, so
parallel attempts never get more; the fifth failure deletes it. A right code works only for the
request that first sets the token's consumed-marker (``setnx``), inside the unit of work that
spends the code: of two racing right answers one makes a session, and the other's transaction,
and so its code, is rolled back.

Wrong codes are counted per person too, across all their MFA tokens, TOTP and recovery code
alike, in fixed windows aligned to the clock and keyed by their AALAI ID: 10 in an hour lock MFA
for them for 15 minutes (429 ``mfa_locked``, with Retry-After), and its count starts again from
zero, so one more failure once the lock is over does not lock again. The lock is checked before
an attempt is counted and before any code is compared, so a locked attempt spends nothing. The
lock emits ``security.detected`` ``mfa_lockout`` once a window. Only the second factor is locked:
whoever proves a first factor still gets a token, but no session until the lock is over.

Recovery codes come ten at a time, as ``XXXXX-XXXXX``: 50 random bits each, base32. They are
shown once and kept as an HMAC (key derived for ``authentication:recovery-code:v1``) of the AALAI
ID and the code. Case, hyphens and spaces do not matter when one is typed. A code works once (a
conditional update revokes it), and a new set revokes the codes left of the last. Each code keeps
the session that made it: when the person adds their first second factor, the codes left that
another session made are revoked (``end_codes_of_other_sessions``), since a token taken from a fresh
session before then could have made them, and a code alone recovers the account. The session that
added that first second factor is kept on the factor's row (``session_id``): while it is new it may
make recovery codes without MFA (``factors.guard_factor_setup``, ``setup_session``), for the
person's own setup, and the codes it makes are its own, so that revocation keeps them.

Without the KV no MFA step starts or ends, and no lock or count is skipped: 503
``mfa_store_unavailable``. Tokens and codes never reach logs, events, audit records or error
messages.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import AalaiError, RateLimited
from aalai_common.ids import new_id
from aalai_common.keys import FieldCipher
from aalai_common.kv import KV
from aalai_common.tokens import Principal
from aalai_common.uow import UoW

from .identity_client import DeviceInfo
from .otp import FailClosedKV, _held, _hold, _window
from .sessions import MAX_TOKEN_LENGTH, token_hash

MFA_DEVICE_KEY_LABEL = "authentication:mfa-device:v1"  # encrypts the device in an MFA token's record
RECOVERY_CODE_KEY_LABEL = "authentication:recovery-code:v1"  # HMAC of the recovery codes
MFA_TTL_S = 300
MFA_ATTEMPTS = 5
MFA_TOKEN_BYTES = 32
RECOVERY_CODES = 10
RECOVERY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # base32 (RFC 4648): 5 bits a character
RECOVERY_CODE_CHARS = 10  # 50 bits
LOCK_AFTER_FAILURES, FAILURE_WINDOW_S, LOCK_S = 10, 3600, 900  # a person's wrong codes, over all their tokens
MFA_METHODS = ("totp", "recovery_code")  # how the MFA step is completed
RECOVERY_ONLY = ("recovery",)  # the token only recovers the account, through a second channel


class MfaKV(FailClosedKV):
    """The KV that MFA tokens live in. Not reaching it is 503: no MFA step starts or ends."""

    store = "MFA store"
    code, message = "mfa_store_unavailable", "Multi-factor sign-in cannot be handled right now"


@dataclass(frozen=True)
class MfaChallenge:
    """What an MFA token stands for: the first factor of a sign-in still waiting for a second."""

    key: str  # the token's SHA-256
    challenge_id: str  # mfc_: what records name
    identity_id: str
    method: str  # the first factor's sign-in method
    amr: list[str]  # and its amr
    delivery: str  # the refresh delivery its request asked for
    device: DeviceInfo  # the device it was made on
    expires_at: float
    attempt: int = 0  # this attempt's number
    first_factor: str | None = None  # the blind index of the destination the first factor proved
    methods: tuple[str, ...] = MFA_METHODS  # how it may be used: MFA_METHODS, or RECOVERY_ONLY


class MfaRefused(AalaiError):
    """A refused MFA step. ``challenge`` is the one it was for, when the token still named one.

    ``alarm``: this refusal is the one that raises the person's alarm.
    """

    default_status = 400

    def __init__(self, code: str, message: str, challenge: MfaChallenge | None = None, *,
                 details: dict | None = None, alarm: bool = False):
        super().__init__(code, message, details=details)
        self.challenge = challenge
        self.alarm = alarm


class MfaLocked(MfaRefused, RateLimited):
    """Too many wrong codes for this person, over all their MFA tokens: 429, with Retry-After."""

    default_status = 429

    def __init__(self, retry_after: int, challenge: MfaChallenge, *, alarm: bool = False):
        super().__init__("mfa_locked", "Too many wrong codes; try again later", challenge,
                         details={"retry_after": retry_after}, alarm=alarm)


def invalid_mfa_token(challenge: MfaChallenge | None = None) -> MfaRefused:
    """Unknown, expired, complete, out of attempts, or shown with another device: sign in again."""
    return MfaRefused("invalid_mfa_token", "This sign-in step has ended; sign in again", challenge)


def invalid_mfa_code(challenge: MfaChallenge) -> MfaRefused:
    return MfaRefused("invalid_mfa_code", "The code is not valid", challenge)


class MfaChallenges:
    def __init__(self, kv: KV, cipher: FieldCipher, clock: Callable[[], float], *, ttl_s: int = MFA_TTL_S,
                 max_attempts: int = MFA_ATTEMPTS):
        self.kv = MfaKV(kv)
        self.cipher = cipher
        self.clock = clock
        self.ttl_s = ttl_s
        self.max_attempts = max_attempts

    def issue(self, *, identity_id: str, method: str, amr: list[str], device: DeviceInfo | None,
              delivery: str, first_factor: str | None = None, methods: tuple[str, ...] = MFA_METHODS) -> str:
        """A new MFA token for a sign-in by ``method`` (``amr``), on ``device``. Given only to its requester.

        ``first_factor``: the blind index of the destination a code proved, for a sign-in by one.
        ``methods``: ``MFA_METHODS``, or ``RECOVERY_ONLY`` for a token that only recovers the account.
        """
        token = secrets.token_urlsafe(MFA_TOKEN_BYTES)
        key = token_hash(token)
        record = {"challenge_id": new_id("mfc"), "identity_id": identity_id, "method": method, "amr": list(amr),
                  "first_factor": first_factor, "delivery": delivery, "expires_at": self.clock() + self.ttl_s,
                  "methods": list(methods),
                  "device": self.cipher.encrypt((device or DeviceInfo()).model_dump_json(), aad=key)}
        self.kv.set(f"mfa:{key}", json.dumps(record), self.ttl_s)
        return token

    def attempt(self, token: str, *, device: DeviceInfo | None, method: str) -> MfaChallenge:
        """Count one attempt at the challenge ``token`` stands for, by ``method``: the challenge, if it may be tried.

        ``device``, when given, must be the one the sign-in began on. ``MfaRefused``
        (``invalid_mfa_token``) otherwise, for a token unknown, expired, complete, or out of attempts, and
        for one whose ``methods`` do not include ``method`` (a recovery-only token), before anything is
        counted; ``MfaLocked`` while MFA is locked for the person, before anything is counted.
        """
        challenge = self.live(token)
        if method not in challenge.methods:  # a recovery-only token completes no sign-in
            raise invalid_mfa_token(challenge)
        wait = _held(self.kv, f"{_person(challenge)}:lock", self.clock())
        if wait:
            raise MfaLocked(wait, challenge)
        if device is not None and device != challenge.device:  # someone else's copy, or a confused client
            self.kv.delete(f"mfa:{challenge.key}")
            raise invalid_mfa_token(challenge)
        # The counter outlives the record and is never reset, so requests that read the record before
        # it was deleted cannot start counting again.
        attempt = self.kv.incr(f"mfa:{challenge.key}:attempts", self.ttl_s)
        if attempt > self.max_attempts:  # a parallel attempt, after the last one allowed
            self.kv.delete(f"mfa:{challenge.key}")
            raise invalid_mfa_token(challenge)
        return replace(challenge, attempt=attempt)

    def failed(self, challenge: MfaChallenge) -> MfaRefused:
        """A wrong code: the refusal to answer with. The last attempt allowed ends the challenge.

        Counted for the person too: the one that makes 10 in the hour locks MFA for them (``MfaLocked``).
        """
        if challenge.attempt >= self.max_attempts:
            self.kv.delete(f"mfa:{challenge.key}")
        now = self.clock()
        window, _ = _window(now, FAILURE_WINDOW_S)
        person = _person(challenge)
        if self.kv.incr(f"{person}:failures:{window}", FAILURE_WINDOW_S + 1) < LOCK_AFTER_FAILURES:
            return invalid_mfa_code(challenge)
        held = _hold(self.kv, f"{person}:lock", LOCK_S, now)
        # Counted afresh after a lock, so one more failure once it is over does not lock again.
        self.kv.delete(f"{person}:failures:{window}")
        alarm = self.kv.setnx(f"{person}:alarm:{window}", "1", FAILURE_WINDOW_S + 1)  # once a window
        return MfaLocked(held or LOCK_S, challenge, alarm=alarm)

    def complete(self, challenge: MfaChallenge) -> None:
        """End the challenge as done, once: ``invalid_mfa_token`` if a racing request did it first.

        Call it in the unit of work that spends the code, so a loser's code is not spent.
        """
        if not self.kv.setnx(f"mfa:{challenge.key}:used", "1", self.ttl_s):
            raise invalid_mfa_token(challenge)
        self.kv.delete(f"mfa:{challenge.key}")

    def live(self, token: str) -> MfaChallenge:
        """The challenge ``token`` stands for, counting no attempt: ``invalid_mfa_token`` if it has ended."""
        if not token or len(token) > MAX_TOKEN_LENGTH:
            raise invalid_mfa_token()
        key = token_hash(token)
        raw = self.kv.get(f"mfa:{key}")
        if raw is None:
            raise invalid_mfa_token()
        record = json.loads(raw)
        challenge = MfaChallenge(
            key=key, challenge_id=record["challenge_id"], identity_id=record["identity_id"], method=record["method"],
            amr=record["amr"], delivery=record["delivery"], expires_at=record["expires_at"],
            first_factor=record.get("first_factor"), methods=tuple(record.get("methods", MFA_METHODS)),
            device=DeviceInfo.model_validate_json(self.cipher.decrypt(record["device"], aad=key)))
        if self.clock() >= challenge.expires_at:
            self.kv.delete(f"mfa:{key}")
            raise invalid_mfa_token(challenge)
        return challenge


def _person(challenge: MfaChallenge) -> str:
    """Where the KV keeps the person's MFA lock and their count of wrong codes."""
    return f"mfa-identity:{challenge.identity_id}"


def _typed(code: str) -> str | None:
    """A recovery code as typed, in the one spelling it is kept as; ``None`` if it cannot be one."""
    typed = "".join(code.split()).replace("-", "").upper()
    if len(typed) != RECOVERY_CODE_CHARS or any(c not in RECOVERY_ALPHABET for c in typed):
        return None
    return typed


class RecoveryCodes:
    def __init__(self, key: bytes):
        self.key = key

    def _digest(self, identity_id: str, code: str) -> str:
        return hmac.new(self.key, f"{identity_id}:{code}".encode(), hashlib.sha256).hexdigest()

    def generate(self, conn: Connection, identity_id: str, *, session_id: str | None, now: datetime
                 ) -> tuple[str, list[str]]:
        """A new set, made by ``session_id``, in place of the codes left: its first code's id, and the codes."""
        conn.execute(text(
            "update authenticators set revoked_at = :now where identity_id = :identity_id"
            " and type = 'recovery_code' and revoked_at is null"), {"now": now, "identity_id": identity_id})
        codes: list[str] = []
        while len(codes) < RECOVERY_CODES:
            code = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CODE_CHARS))
            if code not in codes:
                codes.append(code)
        rows = [{"id": new_id("atr"), "identity_id": identity_id, "code_hash": self._digest(identity_id, code),
                 "session_id": session_id, "now": now} for code in codes]
        conn.execute(text(
            "insert into authenticators (id, identity_id, type, code_hash, session_id, created_at, confirmed_at)"
            " values (:id, :identity_id, 'recovery_code', :code_hash, :session_id, :now, :now)"), rows)
        half = RECOVERY_CODE_CHARS // 2
        return rows[0]["id"], [f"{code[:half]}-{code[half:]}" for code in codes]

    def holds(self, conn: Connection, identity_id: str, code: str) -> bool:
        """Whether ``code`` is one of the person's codes left, spending nothing (``use`` spends it)."""
        typed = _typed(code)
        return typed is not None and conn.execute(text(
            "select 1 from authenticators where identity_id = :identity_id and type = 'recovery_code'"
            " and code_hash = :code_hash and revoked_at is null"),
            {"identity_id": identity_id, "code_hash": self._digest(identity_id, typed)}).first() is not None

    def use(self, conn: Connection, identity_id: str, code: str, *, now: datetime) -> bool:
        """Spend one of the person's codes as a second factor. ``False`` if it is none of theirs left."""
        typed = _typed(code)
        if typed is None:
            return False
        return conn.execute(text(
            "update authenticators set revoked_at = :now, last_used_at = :now where identity_id = :identity_id"
            " and type = 'recovery_code' and code_hash = :code_hash and revoked_at is null"),
            {"now": now, "identity_id": identity_id, "code_hash": self._digest(identity_id, typed)}).rowcount == 1


def end_codes_of_other_sessions(uow: UoW, principal: Principal, *, now: datetime) -> int:
    """When the person adds their first second factor, from ``principal``'s session: revoke the codes left
    that another session made (or no session we know of), and audit it if there were any. How many.

    Call it only for a first second factor, in the transaction that adds it, after the factor guard's
    lock: codes made for the person's own setup, in the same session, are kept.
    """
    revoked = uow.conn.execute(text(
        "update authenticators set revoked_at = :now where identity_id = :identity_id"
        " and type = 'recovery_code' and revoked_at is null and session_id is distinct from :session_id"),
        {"now": now, "identity_id": principal.sub, "session_id": principal.sid}).rowcount
    if revoked:
        uow.audit("auth.recovery_codes.revoked", resource_type="authenticator",
                  details={"count": revoked, "reason": "first_second_factor"})
    return revoked


def recovery_codes_left(conn: Connection, identity_id: str) -> int:
    return conn.execute(text(
        "select count(*) from authenticators where identity_id = :identity_id and type = 'recovery_code'"
        " and revoked_at is null"), {"identity_id": identity_id}).scalar_one()
