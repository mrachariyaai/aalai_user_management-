"""Client authentication at the token endpoint (RFC 6749 §2.3, RFC 7523 §2.2, OIDC Core §9).

A confidential application or an agent authenticates with ``private_key_jwt``: a JWS assertion
signed with a key it registered with identity (``get_client``'s ``jwks``). The assertion must be
ES256 (no other algorithm is tried), with ``iss`` = ``sub`` = the client id, ``aud`` exactly the
issuer identifier (``settings.auth_issuer``, never from a request header) as a single string: no
array, and not the token endpoint's URL, so that an assertion made for another server, or naming
several, is never taken here. ``exp`` must be in the future and at most
``MAX_ASSERTION_LIFETIME_S`` (300 s) ahead by this service's clock, ``nbf`` (if any) passed, and the
``jti`` never seen from that client: each ``jti`` is held in the KV until the assertion expires, so
an assertion works once. A public application authenticates with nothing: it proves the
code is its own with PKCE, and an assertion from one is refused, as is a client secret from anyone.

Every failure is 401 ``invalid_client``; assertions never reach logs, events, audit records or errors.
"""
from __future__ import annotations

import hashlib
import json
from typing import Callable

import jwt
from jwt.algorithms import ECAlgorithm

from aalai_common.kv import KV

from .oidc import OAuthError, OAuthKV

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
MAX_ASSERTION_LENGTH = 4096  # several times a real assertion; anything longer is not looked at
MAX_ASSERTION_LIFETIME_S = 300
MAX_JTI_LENGTH = 256


def invalid_client(description: str) -> OAuthError:
    return OAuthError("invalid_client", description, status=401)


def _refused() -> OAuthError:
    return invalid_client("The client assertion is not valid")


def asserted_client_id(assertion: str | None) -> str | None:
    """The client an assertion says it is from, unverified: for a request that names no ``client_id``
    (RFC 7523 §3.1). ``authenticate`` then proves it."""
    if not assertion or len(assertion) > MAX_ASSERTION_LENGTH:
        return None
    try:
        sub = jwt.decode(assertion, options={"verify_signature": False}).get("sub")
    except jwt.PyJWTError:
        return None
    return sub if isinstance(sub, str) else None


def _keys(client: dict) -> list:
    """The client's registered P-256 public keys."""
    keys = []
    for jwk in client.get("jwks") or []:
        if isinstance(jwk, dict) and jwk.get("kty") == "EC" and jwk.get("crv") == "P-256" and "d" not in jwk:
            try:
                keys.append(ECAlgorithm.from_jwk(json.dumps({k: jwk[k] for k in ("kty", "crv", "x", "y")})))
            except (KeyError, ValueError, jwt.PyJWTError):
                continue
    return keys


class ClientAuthenticator:
    def __init__(self, kv: KV, audience: str, clock: Callable[[], float]):
        self.kv = OAuthKV(kv)
        self.audience = audience  # the issuer identifier
        self.clock = clock

    def authenticate(self, client: dict, params: dict[str, str]) -> None:
        """Check the request's client authentication for ``client`` (as ``get_client`` reports it);
        401 ``invalid_client`` unless it is right for that client."""
        assertion_type, assertion = params.get("client_assertion_type"), params.get("client_assertion")
        if "client_secret" in params:
            raise invalid_client("Client secrets are not used here: authenticate with private_key_jwt")
        if client["client_type"] != "confidential":
            if assertion_type is not None or assertion is not None:
                raise invalid_client("A public client does not authenticate: it uses PKCE")
            return
        if assertion_type != ASSERTION_TYPE or assertion is None:
            raise invalid_client("This client must authenticate with private_key_jwt")
        claims = self._verified(client, assertion)
        self._use_once(client["client_id"], claims)

    def _verified(self, client: dict, assertion: str) -> dict:
        if len(assertion) > MAX_ASSERTION_LENGTH:
            raise _refused()
        try:
            if jwt.get_unverified_header(assertion).get("alg") != "ES256":
                raise _refused()
        except jwt.PyJWTError:
            raise _refused() from None
        client_id = client["client_id"]
        for key in _keys(client):
            try:
                # Times are checked below, by this service's clock.
                claims = jwt.decode(assertion, key, algorithms=["ES256"], audience=self.audience, issuer=client_id,
                                    options={"require": ["iss", "sub", "aud", "exp", "jti"], "strict_aud": True,
                                             "verify_exp": False, "verify_nbf": False, "verify_iat": False})
            except jwt.InvalidSignatureError:
                continue  # another of its keys may have signed it
            except jwt.PyJWTError:
                raise _refused() from None
            self._check(claims, client_id)
            return claims
        raise _refused()

    def _check(self, claims: dict, client_id: str) -> None:
        now, exp, nbf, jti = self.clock(), claims["exp"], claims.get("nbf"), claims["jti"]
        if claims["sub"] != client_id:
            raise _refused()
        if not isinstance(claims["aud"], str) or claims["aud"] != self.audience:  # as strict_aud has it
            raise _refused()
        if type(exp) not in (int, float) or not now < exp <= now + MAX_ASSERTION_LIFETIME_S:
            raise _refused()
        if nbf is not None and (type(nbf) not in (int, float) or nbf > now):
            raise _refused()
        if not isinstance(jti, str) or not 0 < len(jti) <= MAX_JTI_LENGTH:
            raise _refused()

    def _use_once(self, client_id: str, claims: dict) -> None:
        jti = hashlib.sha256(claims["jti"].encode("utf-8", "surrogatepass")).hexdigest()
        lifetime = max(1, int(claims["exp"] - self.clock()) + 1)
        if not self.kv.setnx(f"oauth:jti:{client_id}:{jti}", "1", lifetime):
            raise invalid_client("This client assertion was already used")
