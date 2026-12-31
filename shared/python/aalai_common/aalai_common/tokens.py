"""Verification of AALAI user/agent/application access tokens (ES256, JWKS)."""
from __future__ import annotations

import json
import logging
import threading
import time
from typing import Callable, Literal

import jwt
from jwt.algorithms import ECAlgorithm
from pydantic import BaseModel

from .errors import ServiceUnavailable, Unauthorized
from .kv import KV

log = logging.getLogger("aalai.tokens")


class Principal(BaseModel):
    sub: str
    kind: Literal["user", "agent", "application"] = "user"
    sid: str | None = None
    client_id: str | None = None
    scopes: list[str] = []
    act: str | None = None
    amr: list[str] = []


class SessionRevocations:
    """Signed-out session ids. When the store cannot be reached, both calls fail closed (503)."""

    def __init__(self, kv: KV):
        self.kv = kv

    @staticmethod
    def _key(sid: str) -> str:
        return f"auth:rev:sid:{sid}"

    def revoke(self, sid: str, ttl_s: int = 900) -> None:
        try:
            self.kv.set(self._key(sid), "1", ttl_s=ttl_s)
        except Exception as e:
            raise self._down(e) from e

    def is_revoked(self, sid: str) -> bool:
        try:
            return self.kv.get(self._key(sid)) is not None
        except Exception as e:
            raise self._down(e) from e

    @staticmethod
    def _down(e: Exception) -> ServiceUnavailable:
        log.warning("session store unavailable (%s)", type(e).__name__)
        return ServiceUnavailable("session_store_unavailable", "Sessions cannot be checked right now")


class JwksCache:
    """Signing keys of the authentication service, cached for ``ttl_s``.

    A failed refresh keeps serving the keys already held (503 only when there are none). A
    refetch (for an expired cache or an unknown ``kid``) happens at most once per
    ``refetch_interval_s``, so unknown-kid tokens cannot make every request wait on a fetch.
    """

    def __init__(self, fetch: Callable[[], dict], ttl_s: int = 300, refetch_interval_s: float = 30,
                 clock: Callable[[], float] = time.monotonic):
        self._fetch = fetch
        self._ttl = ttl_s
        self._refetch = refetch_interval_s
        self._clock = clock
        self._keys: dict[str, object] = {}
        self._loaded_at: float | None = None
        self._tried_at: float | None = None
        self._lock = threading.Lock()

    def _may_fetch(self) -> bool:
        return self._tried_at is None or self._clock() - self._tried_at >= self._refetch

    def _refresh(self) -> None:
        self._tried_at = self._clock()
        try:
            jwks = self._fetch()
            keys = {k["kid"]: ECAlgorithm.from_jwk(json.dumps(k)) for k in jwks.get("keys", [])
                    if k.get("kty") == "EC" and "kid" in k}
        except Exception as e:
            log.warning("JWKS refresh failed (%s); %s", type(e).__name__,
                        "serving cached keys" if self._keys else "no keys held")
            return
        self._keys, self._loaded_at = keys, self._tried_at

    def key(self, kid: str):
        with self._lock:
            expired = self._loaded_at is None or self._clock() - self._loaded_at > self._ttl
            if expired and self._may_fetch():
                self._refresh()
            if kid not in self._keys and self._may_fetch():
                self._refresh()  # key rotation: refetch, at most once per interval
            if not self._keys:
                raise ServiceUnavailable("auth_keys_unavailable", "Token keys cannot be loaded right now")
            if kid not in self._keys:
                raise Unauthorized("unknown_key", "Token signed by an unknown key")
            return self._keys[kid]


class TokenVerifier:
    def __init__(self, issuer: str, audience: str, jwks: JwksCache, revocations: SessionRevocations):
        self.issuer = issuer
        self.audience = audience
        self.jwks = jwks
        self.revocations = revocations

    def verify(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise Unauthorized("invalid_token", "Malformed token") from None
        if header.get("alg") != "ES256" or not header.get("kid"):
            raise Unauthorized("invalid_token", "Unsupported token")
        key = self.jwks.key(header["kid"])
        try:
            claims = jwt.decode(token, key, algorithms=["ES256"], audience=self.audience,
                                issuer=self.issuer, leeway=5,
                                options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.PyJWTError as e:
            raise Unauthorized("invalid_token", f"Token rejected: {type(e).__name__}") from None
        sid = claims.get("sid")
        if sid and self.revocations.is_revoked(sid):
            raise Unauthorized("session_revoked", "Session has been signed out")
        act = claims.get("act")
        return Principal(
            sub=claims["sub"],
            kind=claims.get("aalai_kind", "user"),
            sid=sid,
            client_id=claims.get("client_id") or claims.get("azp"),
            scopes=[s for s in str(claims.get("scope", "")).split() if s],
            act=act.get("sub") if isinstance(act, dict) else None,
            amr=list(claims.get("amr", [])),
        )
