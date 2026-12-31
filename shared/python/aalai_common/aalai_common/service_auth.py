"""Service-to-service identity: per-service ES256 keys, short-lived signed tokens."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, Request
from jwt.algorithms import ECAlgorithm

from .errors import Forbidden, Unauthorized
from .ids import new_id

TOKEN_TTL_S = 60
LEEWAY_S = 5


def generate_service_keys(names: list[str], keys_dir: Path) -> Path:
    """Create missing P-256 keys and (re)write the public registry. Never overwrites keys."""
    keys_dir = Path(keys_dir)
    svc_dir = keys_dir / "services"
    svc_dir.mkdir(parents=True, exist_ok=True)
    registry_path = keys_dir / "service-registry.json"
    registry = json.loads(registry_path.read_text()) if registry_path.exists() else {}
    for name in names:
        pem = svc_dir / f"{name}.key.pem"
        if not pem.exists():
            key = ec.generate_private_key(ec.SECP256R1())
            data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
            fd = os.open(pem, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        key = serialization.load_pem_private_key(pem.read_bytes(), password=None)
        registry[name] = json.loads(ECAlgorithm.to_jwk(key.public_key()))
    registry_path.write_text(json.dumps(registry, indent=2, sort_keys=True))
    return registry_path


class ServiceKeyRegistry:
    def __init__(self, jwks: dict[str, dict]):
        self._keys = {name: ECAlgorithm.from_jwk(json.dumps(jwk)) for name, jwk in jwks.items()}

    @classmethod
    def load(cls, path: Path | str) -> "ServiceKeyRegistry":
        return cls(json.loads(Path(path).read_text()))

    def public_key(self, name: str):
        try:
            return self._keys[name]
        except KeyError:
            raise Unauthorized("unknown_service", "Unknown calling service") from None


class ServiceSigner:
    def __init__(self, name: str, keys_dir: Path):
        self.name = name
        pem = Path(keys_dir) / "services" / f"{name}.key.pem"
        self._key = serialization.load_pem_private_key(pem.read_bytes(), password=None)

    def token(self, audience: str, now: float | None = None) -> str:
        iat = int(now if now is not None else time.time())
        claims = {"iss": self.name, "aud": audience, "iat": iat, "exp": iat + TOKEN_TTL_S,
                  "jti": new_id("stk")}
        return jwt.encode(claims, self._key, algorithm="ES256")


class ServiceVerifier:
    def __init__(self, self_name: str, registry: ServiceKeyRegistry):
        self.self_name = self_name
        self.registry = registry

    def verify(self, token: str) -> str:
        try:
            if jwt.get_unverified_header(token).get("alg") != "ES256":
                raise Unauthorized("invalid_service_token", "Unsupported token algorithm")
            issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
        except jwt.PyJWTError:
            raise Unauthorized("invalid_service_token", "Malformed service token") from None
        key = self.registry.public_key(issuer)
        try:
            jwt.decode(token, key, algorithms=["ES256"], audience=self.self_name, issuer=issuer,
                       leeway=LEEWAY_S, options={"require": ["exp", "iat", "iss", "aud"]})
        except jwt.PyJWTError as e:
            raise Unauthorized("invalid_service_token", f"Service token rejected: {type(e).__name__}") from None
        return issuer


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise Unauthorized("unauthenticated", "Service token required")
    return token


def require_service(*allowed: str):
    """Dependency for internal endpoints: verifies the calling service, enforces an allowlist."""
    allowed_set = set(allowed)

    def dependency(request: Request) -> str:
        caller = request.app.state.service_verifier.verify(_bearer(request))
        if allowed_set and caller not in allowed_set:
            raise Forbidden("service_not_allowed", f"Service {caller!r} may not call this endpoint")
        return caller

    return Depends(dependency)
