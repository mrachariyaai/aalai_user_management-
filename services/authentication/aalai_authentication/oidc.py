"""OpenID Connect for applications: authorization codes, PKCE and the id_token.

Every OAuth/OIDC client is a third-party application: AALAI's own apps sign in without a client_id.

- An authorization code is 32 random bytes, base64url, shown once: in the redirect back to the
  application. The KV keeps, under the code's SHA-256 and for ``CODE_TTL_S`` (60 s) by this
  service's clock, what it was issued for: the application and its redirect URI, the PKCE
  challenge (S256 only), the scope and nonce, and the person, the session they allowed it from, that
  session's device and ``amr``, and when they signed in (the id_token's ``auth_time``).
- A code is redeemed once (RFC 6749 §4.1.2, §10.5). The redemption is claimed by one atomic
  ``setnx`` of the code's *redeemed* mark, which the winner then sets to the session it started. Any
  later or racing redemption sets the code's *replayed* mark, then revokes the session on the
  redeemed mark (if it holds one yet); a winner that finds the replayed mark once it has recorded its
  session revokes that session itself. However the two interleave, the code's session ends, and
  every redemption but a lone first one is ``invalid_grant``. The marks outlive the code.
- The id_token is signed as access tokens are (ES256, the current token-signing key, its ``kid``)
  with header ``typ`` "JWT" and ``aud`` the application, so no service takes it for an access token.
  Its claims name the person only by their AALAI ID and DID: no personal claims.
- Without the KV nothing is issued or redeemed: 503 ``temporarily_unavailable``. Codes, verifiers,
  assertions and tokens never reach logs, events, audit records or error messages.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from typing import Callable, Iterator

import jwt

from aalai_common.errors import AalaiError, ServiceUnavailable
from aalai_common.kv import KV

from .keys import TokenKeys
from .otp import FailClosedKV

CODE_BYTES = 32
CODE_TTL_S = 60
MARK_TTL_S = 900  # a redeemed code is recognised this long: a replay within it still revokes its session
MAX_CODE_LENGTH = 128  # far above a real code; anything longer names none
ID_TOKEN_TYPE = "JWT"
ID_TOKEN_TTL_S = 600
SCOPES = frozenset({"openid"})  # Phase 1; the Consent Manager's scopes arrive with Plan 6
CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")  # BASE64URL(SHA-256(verifier)), RFC 7636 §4.2
VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")  # RFC 7636 §4.1


class OAuthError(AalaiError):
    """A refusal in the RFC 6749 §5.2 shape: ``{"error", "error_description", "request_id"}``."""

    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(error, description, status=status)


def invalid_request(description: str) -> OAuthError:
    return OAuthError("invalid_request", description)


def invalid_grant(description: str = "The authorization code or refresh token is not valid") -> OAuthError:
    return OAuthError("invalid_grant", description)


@contextmanager
def rfc6749_errors() -> Iterator[None]:
    """An outage below (the KV, the revocation store, identity) answered as RFC 6749 says: 503
    ``temporarily_unavailable``."""
    try:
        yield
    except ServiceUnavailable as e:
        raise OAuthError("temporarily_unavailable", e.message, status=503) from None


class OAuthKV(FailClosedKV):
    """Where codes, their marks and client assertions' ``jti`` live; 503 if it cannot be reached."""

    store = "OAuth store"
    code, message = "temporarily_unavailable", "Signing in to applications is unavailable right now; try again"


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def pkce_matches(verifier: str | None, challenge: str) -> bool:
    """Whether ``verifier`` is the one ``challenge`` was made from (S256 only), in constant time."""
    if not isinstance(verifier, str) or not VERIFIER.fullmatch(verifier):
        return False
    return hmac.compare_digest(s256(verifier), challenge)


def granted_scope(requested) -> str | None:
    """The scope to grant for ``requested``: it must name "openid" and nothing unknown. ``None``: refuse."""
    if not isinstance(requested, str):
        return None
    values = set(requested.split(" ")) - {""}
    if "openid" not in values or not values <= SCOPES:
        return None
    return " ".join(sorted(values))


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class CodeGrant:
    """What a code was issued for."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str
    nonce: str | None
    identity_id: str  # the person
    session_id: str  # the session they allowed it from
    device_id: str | None  # and its device
    amr: list[str]
    auth_time: int  # when that session was signed in
    expires_at: float  # by this service's clock


class AuthorizationCodes:
    def __init__(self, kv: KV, clock: Callable[[], float], *, ttl_s: int = CODE_TTL_S):
        self.kv = OAuthKV(kv)
        self.clock = clock
        self.ttl_s = ttl_s

    @staticmethod
    def _key(digest: str, part: str = "") -> str:
        return f"oauth:code:{digest}{part}"

    def issue(self, **grant) -> str:
        """A new code for ``grant`` (``CodeGrant``'s fields but ``expires_at``)."""
        code = base64.urlsafe_b64encode(secrets.token_bytes(CODE_BYTES)).rstrip(b"=").decode()
        record = CodeGrant(**grant, expires_at=self.clock() + self.ttl_s)
        self.kv.set(self._key(_digest(code)), json.dumps(asdict(record)), self.ttl_s)
        return code

    def find(self, code: str) -> tuple[str, CodeGrant | None]:
        """The code's digest, and what it was issued for while it lasts (else ``None``)."""
        if not code or len(code) > MAX_CODE_LENGTH:
            return "", None
        digest = _digest(code)
        stored = self.kv.get(self._key(digest))
        if stored is None:
            return digest, None
        grant = CodeGrant(**json.loads(stored))
        return digest, grant if grant.expires_at > self.clock() else None

    def redeemed(self, digest: str) -> str | None:
        """The code's redeemed mark: ``"-"`` while its first redemption starts a session, then that session's id."""
        return self.kv.get(self._key(digest, ":redeemed")) if digest else None

    def claim(self, digest: str) -> bool:
        """The one atomic step that redeems a code: ``True`` for the first caller only."""
        return self.kv.setnx(self._key(digest, ":redeemed"), "-", MARK_TTL_S)

    def record_session(self, digest: str, session_id: str) -> None:
        self.kv.set(self._key(digest, ":redeemed"), session_id, MARK_TTL_S)

    def mark_replayed(self, digest: str) -> None:
        self.kv.set(self._key(digest, ":replayed"), "1", MARK_TTL_S)

    def replayed(self, digest: str) -> bool:
        return self.kv.get(self._key(digest, ":replayed")) is not None


def id_token(keys: TokenKeys, *, issuer: str, sub: str, client_id: str, sid: str, amr: list[str],
             auth_time: int, nonce: str | None, did: str, now: int) -> str:
    """The id_token of a sign-in to ``client_id``: who (the AALAI ID and DID), how and when, and nothing else."""
    claims = {"iss": issuer, "sub": sub, "aud": client_id, "azp": client_id, "exp": now + ID_TOKEN_TTL_S,
              "iat": now, "auth_time": auth_time, "amr": list(amr), "sid": sid, "aalai_did": did}
    if nonce is not None:
        claims["nonce"] = nonce
    key = keys.signer()
    return jwt.encode(claims, key.private_key, algorithm="ES256", headers={"typ": ID_TOKEN_TYPE, "kid": key.kid})
