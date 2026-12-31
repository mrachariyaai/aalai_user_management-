"""One-time codes: issued once, tried at most five times, used once; and the limits around them.

A code is 6 digits. The KV entry ``otp:<otp_id>`` (300 s) holds only the code's HMAC (bound to
the otp_id), the purpose and channel, the destination encrypted (``aad`` = the otp_id), the
destination's blind index and the expiry time. Attempts are counted apart with an atomic
increment, so parallel guesses never get more than five tries, and the fifth failure deletes the
entry. A right code works only for the request that first marks it used (``setnx``): two racing
verifies sign in once.

Every destination is keyed by the blind index of its normalized spelling, so all spellings of
one number or address share its limits. They are counted per destination and client IP, so that
one IP cannot take every code a destination may have and keep its owner from signing in: 5 sends
per 15 minutes and 30 s between sends. Every IP together may have 30 codes an hour for one
destination: the next is refused as any limit is (429 ``rate_limited``), and the first refused
raises ``security.detected`` ``otp_flood`` (high) once that hour, naming nobody. A client IP may ask
for 30 codes an hour. Windows are fixed and aligned to the clock, as the gateway's are. A send is
counted against each limit only once those before it let it through, and against the cross-IP cap
last: refused sends never use up a destination's hour.

Wrong codes lock out the client, not the destination, so nobody can lock a person out of their own
account: 10 failed codes for one destination from one client IP in an hour lock that IP out of
that destination (sending and verifying) for 15 minutes, and its count starts again from zero.
The failures for a destination from every IP only raise the alarm: the 10th in an hour emits
``security.detected`` ``otp_lockout`` once.

Without the KV nothing is sent or accepted: 503 ``otp_store_unavailable``. Codes and
destinations never reach logs, events, audit records or error messages.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import secrets
from dataclasses import dataclass
from typing import Callable

from aalai_common.errors import AalaiError, RateLimited, ServiceUnavailable, ValidationFailed
from aalai_common.identifiers import normalize_identifier
from aalai_common.ids import is_valid_id, new_id
from aalai_common.keys import FieldCipher, blind_index
from aalai_common.kv import KV

from .sessions import MAX_TOKEN_LENGTH, token_hash

log = logging.getLogger("aalai.authentication.otp")

# One key per purpose, each derived from the master key.
CODE_KEY_LABEL = "authentication:otp:v1"  # HMAC of the codes
DESTINATION_KEY_LABEL = "authentication:otp-destination:v1"  # encrypts destinations in the KV
INDEX_KEY_LABEL = "authentication:otp-index:v1"  # blind index that keys every per-destination limit

CODE_DIGITS = 6
RESEND_AFTER_S = 30
DESTINATION_SENDS, DESTINATION_WINDOW_S = 5, 900  # for one destination from one client IP
DESTINATION_CAP, DESTINATION_CAP_WINDOW_S = 30, 3600  # for one destination from every IP together
IP_SENDS, IP_WINDOW_S = 30, 3600
FLOOD_ALARM = {"kind": "otp_flood", "severity": "high"}
LOCK_AFTER_FAILURES, FAILURE_WINDOW_S, LOCK_S = 10, 3600, 900
REGISTRATION_TTL_S = 600
REGISTRATION_TOKEN_BYTES = 32


def normalize_destination(channel: str, value: str) -> str:
    """The one spelling of a mobile number or email address; 422 ``invalid_identifier``, as identity says."""
    try:
        normalized = normalize_identifier(channel, value)
        normalized.encode()  # a lone surrogate can be neither indexed nor sent
    except ValueError:
        raise ValidationFailed("invalid_identifier",
                               "A valid email address or mobile number is required") from None
    return normalized


class InvalidOtp(AalaiError):
    """Wrong, expired, unknown, already used or meant for something else: all answer alike.

    ``alarm``: this failure was the one that raises the destination's alarm.
    """

    default_code, default_status = "invalid_otp", 400

    def __init__(self, *, alarm: bool = False):
        super().__init__(message="The code is not valid; ask for a new one if it has expired")
        self.alarm = alarm


class OtpLocked(RateLimited):
    """Too many wrong codes for this destination from this client IP. ``alarm`` as for ``InvalidOtp``."""

    def __init__(self, retry_after: int, *, alarm: bool = False):
        super().__init__("otp_locked", "Too many wrong codes; try again later",
                         details={"retry_after": retry_after})
        self.alarm = alarm


class SendLimited(RateLimited):
    """Too many codes asked for. ``alarm``: this refusal is the one that raises the destination's flood alarm."""

    def __init__(self, retry_after: int, *, alarm: bool = False):
        super().__init__("rate_limited", "Too many codes asked for; try again later",
                         details={"retry_after": retry_after})
        self.alarm = alarm


def _rate_limited(retry_after: int, *, alarm: bool = False) -> SendLimited:
    return SendLimited(retry_after, alarm=alarm)


def _invalid_registration_token() -> AalaiError:
    return AalaiError("invalid_registration_token",
                      "The registration token is not valid; verify a new code", status=400)


class FailClosedKV:
    """The KV that one-time codes live in. Not reaching it is 503: nothing is sent or accepted.

    A subclass names the 503 of another store kept there (``store``, ``code``, ``message``).
    """

    store = "OTP store"
    code, message = "otp_store_unavailable", "One-time codes cannot be handled right now"

    def __init__(self, kv: KV):
        self._kv = kv

    def _call(self, method: str, *args):
        try:
            return getattr(self._kv, method)(*args)
        except Exception as e:
            log.warning("%s unavailable (%s)", self.store, type(e).__name__)
            raise ServiceUnavailable(self.code, self.message) from e

    def get(self, key: str) -> str | None:
        return self._call("get", key)

    def set(self, key: str, value: str, ttl_s: int) -> None:
        self._call("set", key, value, ttl_s)

    def setnx(self, key: str, value: str, ttl_s: int) -> bool:
        return self._call("setnx", key, value, ttl_s)

    def incr(self, key: str, ttl_s: int) -> int:
        return self._call("incr", key, ttl_s)

    def delete(self, key: str) -> None:
        self._call("delete", key)


def _window(now: float, length_s: int) -> tuple[int, int]:
    """The fixed window ``now`` falls in, and the whole seconds until it ends."""
    return int(now // length_s), math.ceil(length_s - now % length_s)


def _hold(kv: FailClosedKV, key: str, seconds: int, now: float) -> int:
    """Claim ``key`` for ``seconds`` from ``now``: 0 if claimed, else the whole seconds the holder has left.

    The value is the time it is held until by the app's clock, which decides; the KV expiry only cleans up.
    """
    until = repr(now + seconds)
    if kv.setnx(key, until, seconds):
        return 0
    held = kv.get(key)
    if held is not None and float(held) > now:
        return math.ceil(float(held) - now)
    kv.set(key, until, seconds)  # past its time by this clock
    return 0


def _held(kv: FailClosedKV, key: str, now: float) -> int:
    """The whole seconds ``key``, claimed by ``_hold``, is held for yet: 0 if it is not."""
    until = kv.get(key)
    return math.ceil(float(until) - now) if until is not None and float(until) > now else 0


class OtpLimits:
    """How often a destination and an IP may be sent codes, and the lock on an IP guessing at one.

    ``index`` arguments are blind indexes of destinations (``OtpStore.index``); IPs are kept as
    blind indexes too, so no IP is in clear in the KV either.
    """

    def __init__(self, kv: FailClosedKV, index_key: bytes, clock: Callable[[], float]):
        self.kv = kv
        self.index_key = index_key
        self.clock = clock

    def _client(self, ip: str | None) -> str:
        return blind_index(self.index_key, f"ip:{ip or 'unknown'}")

    def check_lock(self, index: str, ip: str | None) -> None:
        """429 ``otp_locked`` while this IP is locked out of the destination."""
        wait = _held(self.kv, f"otp-dest:{index}:ip:{self._client(ip)}:lock", self.clock())
        if wait:
            raise OtpLocked(wait)

    def check_send(self, index: str, ip: str | None) -> None:
        """Count a send; 429 ``otp_locked`` or ``rate_limited`` (``SendLimited``, with ``retry_after``) if it
        may not go. The refusal that first finds the destination's cross-IP cap reached has ``alarm`` set."""
        self.check_lock(index, ip)
        now = self.clock()
        client = self._client(ip)
        window, retry = _window(now, IP_WINDOW_S)
        if self.kv.incr(f"otp-ip:{client}:sends:{window}", IP_WINDOW_S + 1) > IP_SENDS:
            raise _rate_limited(retry)
        # The destination's own limits, for this IP: another IP's sends never use them up.
        wait = _hold(self.kv, f"otp-dest:{index}:ip:{client}:cooldown", RESEND_AFTER_S, now)
        if wait:
            raise _rate_limited(wait)
        window, retry = _window(now, DESTINATION_WINDOW_S)
        if self.kv.incr(f"otp-dest:{index}:ip:{client}:sends:{window}", DESTINATION_WINDOW_S + 1) > DESTINATION_SENDS:
            raise _rate_limited(retry)
        # And every IP together: many IPs could otherwise send a destination codes without end.
        window, retry = _window(now, DESTINATION_CAP_WINDOW_S)
        if self.kv.incr(f"otp-dest:{index}:sends:{window}", DESTINATION_CAP_WINDOW_S + 1) > DESTINATION_CAP:
            alarm = self.kv.setnx(f"otp-dest:{index}:flood-alarm:{window}", "1", DESTINATION_CAP_WINDOW_S + 1)
            raise _rate_limited(retry, alarm=alarm)

    def record_failure(self, index: str, ip: str | None) -> InvalidOtp | OtpLocked:
        """Count a failed code for the destination from this IP: the refusal to answer it with."""
        now = self.clock()
        window, _ = _window(now, FAILURE_WINDOW_S)
        # All IPs together only raise the alarm, once a window: locking the destination itself
        # would let anyone lock its owner out.
        alarm = self.kv.incr(f"otp-dest:{index}:failures:{window}", FAILURE_WINDOW_S + 1) == LOCK_AFTER_FAILURES
        client = f"otp-dest:{index}:ip:{self._client(ip)}"
        if self.kv.incr(f"{client}:failures:{window}", FAILURE_WINDOW_S + 1) < LOCK_AFTER_FAILURES:
            return InvalidOtp(alarm=alarm)
        held = _hold(self.kv, f"{client}:lock", LOCK_S, now)
        # Counted afresh after a lock, so one more failure once it is over does not lock again.
        self.kv.delete(f"{client}:failures:{window}")
        return OtpLocked(held or LOCK_S, alarm=alarm)


@dataclass(frozen=True)
class OtpClaim:
    """What a right code proves: control of ``destination`` (normalized) on ``channel``."""

    channel: str
    destination: str


class OtpStore:
    def __init__(self, kv: KV, cipher: FieldCipher, index_key: bytes, code_key: bytes,
                 clock: Callable[[], float], *, ttl_s: int = 300, max_attempts: int = 5):
        self.kv = FailClosedKV(kv)
        self.cipher = cipher
        self.index_key = index_key
        self.code_key = code_key
        self.clock = clock
        self.ttl_s = ttl_s
        self.max_attempts = max_attempts
        self.limits = OtpLimits(self.kv, index_key, clock)

    def index(self, channel: str, destination: str) -> str:
        return blind_index(self.index_key, f"{channel}:{destination}")

    def _digest(self, otp_id: str, code: str) -> str:
        return hmac.new(self.code_key, f"{otp_id}:{code}".encode("utf-8", "surrogatepass"),
                        hashlib.sha256).hexdigest()

    def issue(self, channel: str, destination: str, purpose: str, *, ip: str | None) -> tuple[str, str]:
        """A new code for ``destination``, within the limits: ``(otp_id, code)``. The caller sends it."""
        destination = normalize_destination(channel, destination)
        index = self.index(channel, destination)
        self.limits.check_send(index, ip)
        otp_id = new_id("otp")
        code = f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"
        record = {"code_hmac": self._digest(otp_id, code), "purpose": purpose, "channel": channel,
                  "destination": self.cipher.encrypt(destination, aad=otp_id), "index": index,
                  "expires_at": self.clock() + self.ttl_s}
        self.kv.set(f"otp:{otp_id}", json.dumps(record), self.ttl_s)
        return otp_id, code

    def verify(self, otp_id: str, code: str, purpose: str, *, ip: str | None) -> OtpClaim:
        """Use the code: 400 ``InvalidOtp``, or 429 ``OtpLocked`` while ``ip`` is locked out of its destination."""
        record = self._live(otp_id)
        self.limits.check_lock(record["index"], ip)
        # The counter outlives the entry and is never reset, so requests that read the entry before
        # it was deleted cannot start counting again.
        attempts = self.kv.incr(f"otp:{otp_id}:attempts", self.ttl_s)
        if attempts > self.max_attempts:  # a parallel guess, after the last one allowed
            self.kv.delete(f"otp:{otp_id}")
            raise InvalidOtp()
        if record["purpose"] != purpose or not hmac.compare_digest(record["code_hmac"], self._digest(otp_id, code)):
            if attempts >= self.max_attempts:
                self.kv.delete(f"otp:{otp_id}")
            raise self.limits.record_failure(record["index"], ip)
        if not self.kv.setnx(f"otp:{otp_id}:used", "1", self.ttl_s):
            raise InvalidOtp()  # a racing request with the same code used it first
        self.kv.delete(f"otp:{otp_id}")
        return OtpClaim(record["channel"], self.cipher.decrypt(record["destination"], aad=otp_id))

    def _live(self, otp_id: str) -> dict:
        if not is_valid_id(otp_id, "otp"):
            raise InvalidOtp()
        raw = self.kv.get(f"otp:{otp_id}")
        if raw is None:
            raise InvalidOtp()
        record = json.loads(raw)
        if self.clock() >= record["expires_at"]:
            self.kv.delete(f"otp:{otp_id}")
            raise InvalidOtp()
        return record


class RegistrationTokens:
    """Proof that someone controls a destination that has no account yet: usable once, for 10 minutes.

    A token is 32 random bytes, base64url, and is given only to the person. The KV keeps its
    SHA-256, which is also the token's id, beside the destination encrypted with ``aad`` = that id.
    """

    def __init__(self, kv: KV, cipher: FieldCipher, clock: Callable[[], float], ttl_s: int = REGISTRATION_TTL_S):
        self.kv = FailClosedKV(kv)
        self.cipher = cipher
        self.clock = clock
        self.ttl_s = ttl_s

    def issue(self, claim: OtpClaim) -> str:
        token = secrets.token_urlsafe(REGISTRATION_TOKEN_BYTES)
        token_id = token_hash(token)
        record = {"channel": claim.channel, "destination": self.cipher.encrypt(claim.destination, aad=token_id),
                  "expires_at": self.clock() + self.ttl_s}
        self.kv.set(f"registration:{token_id}", json.dumps(record), self.ttl_s)
        return token

    def redeem(self, token: str) -> OtpClaim:
        """The destination the token proves; 400 ``invalid_registration_token`` if unknown, expired or used."""
        if not token or len(token) > MAX_TOKEN_LENGTH:
            raise _invalid_registration_token()
        token_id = token_hash(token)
        raw = self.kv.get(f"registration:{token_id}")
        if raw is None:
            raise _invalid_registration_token()
        record = json.loads(raw)
        if self.clock() >= record["expires_at"]:
            raise _invalid_registration_token()
        if not self.kv.setnx(f"registration:{token_id}:used", "1", self.ttl_s):
            raise _invalid_registration_token()  # a racing request redeemed it first
        self.kv.delete(f"registration:{token_id}")
        return OtpClaim(record["channel"], self.cipher.decrypt(record["destination"], aad=token_id))
