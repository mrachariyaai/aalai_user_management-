"""Verification of AALAI user/agent/application access tokens (ES256, JWKS)."""
from __future__ import annotations

import json
import threading
import time
from typing import Callable, Literal

import jwt
from jwt.algorithms import ECAlgorithm
from pydantic import BaseModel

from .errors import Unauthorized
from .kv import KV


class Principal(BaseModel):
    sub: str
    kind: Literal["user", "agent", "application"] = "user"
    sid: str | None = None
    client_id: str | None = None
    scopes: list[str] = []
    act: str | None = None
    amr: list[str] = []


class SessionRevocations:
    def __init__(self, kv: KV):
        self.kv = kv

    @staticmethod
    def _key(sid: str) -> str:
        return f"auth:rev:sid:{sid}"

    def revoke(self, sid: str, ttl_s: int = 900) -> None:
        self.kv.set(self._key(sid), "1", ttl_s=ttl_s)

    def is_revoked(self, sid: str) -> bool:
        return self.kv.get(self._key(sid)) is not None


class JwksCache:
    def __init__(self, fetch: Callable[[], dict], ttl_s: int = 300):
        self._fetch = fetch
        self._ttl = ttl_s
        self._keys: dict[str, object] = {}
        self._at = 0.0
        self._lock = threading.Lock()

    def _load(self) -> None:
        jwks = self._fetch()
        self._keys = {k["kid"]: ECAlgorithm.from_jwk(json.dumps(k)) for k in jwks.get("keys", [])
                      if k.get("kty") == "EC" and "kid" in k}
        self._at = time.monotonic()

    def key(self, kid: str):
        with self._lock:
            if not self._keys or time.monotonic() - self._at > self._ttl:
                self._load()
            if kid not in self._keys:
                self._load()  # key rotation: refetch once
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
