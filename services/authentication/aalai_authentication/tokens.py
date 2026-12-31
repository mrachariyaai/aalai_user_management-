"""Access tokens: ES256 JWTs of type ``at+jwt`` (RFC 9068) that every AALAI service verifies.

The claims name the identity, session and client only by their ids: never a personal value.
"""
from __future__ import annotations

from typing import Callable, Iterable

import jwt

from aalai_common.app import PLATFORM_AUDIENCE
from aalai_common.ids import new_ulid

from .keys import TokenKeys

ACCESS_TOKEN_TYPE = "at+jwt"
KINDS = ("user", "agent", "application")


class TokenIssuer:
    def __init__(self, keys: TokenKeys, issuer: str, ttl_s: int, clock: Callable[[], float]):
        self.keys = keys
        self.issuer = issuer
        self.ttl_s = ttl_s
        self.clock = clock

    def access_token(self, *, sub: str, kind: str, sid: str, scopes: Iterable[str] = (),
                     client_id: str | None = None, act: str | None = None, amr: Iterable[str] = (),
                     issued_at: int | None = None) -> str:
        """``act`` is the id of whoever the token acts for; ``amr`` how the session was signed in (left out
        when nothing was: client credentials). ``issued_at`` is the token's ``iat`` if not now, so that a
        caller can end a session exactly when its token does."""
        if not sid:
            raise ValueError("an access token needs a session id: without one it could not be revoked")
        if kind not in KINDS:
            raise ValueError(f"unknown token kind {kind!r}")
        iat = int(self.clock()) if issued_at is None else issued_at
        claims = {"iss": self.issuer, "aud": PLATFORM_AUDIENCE, "sub": sub, "iat": iat, "exp": iat + self.ttl_s,
                  "jti": new_ulid(), "aalai_kind": kind, "sid": sid}
        scope = " ".join(scopes)
        if scope:
            claims["scope"] = scope
        if client_id:
            claims["client_id"] = claims["azp"] = client_id
        if act:
            claims["act"] = {"sub": act}
        if amr:
            claims["amr"] = list(amr)
        key = self.keys.signer()
        return jwt.encode(claims, key.private_key, algorithm="ES256",
                          headers={"typ": ACCESS_TOKEN_TYPE, "kid": key.kid})
