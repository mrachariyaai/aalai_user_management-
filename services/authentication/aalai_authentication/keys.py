"""Token signing keys: every ``*.key.pem`` in the key directory is published, and one of them signs.

Keys are P-256 private keys in PKCS#8 PEM, created once with mode 0600 and never overwritten. To
rotate, add a freshly generated key file (for example ``openssl genpkey -algorithm EC -pkeyopt
ec_paramgen_curve:P-256``). It is published at once, but signs only once the file is older than
``NEW_KEY_DELAY_S``: by then every service's key cache has been refreshed and holds it. The first
key, made when the directory is empty, signs at once: no service can hold an older cache of keys.
Removing a key takes a restart.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from aalai_common.keys import create_file_once

log = logging.getLogger("aalai.authentication.keys")

NEW_KEY_DELAY_S = 330  # the services' JWKS cache lifetime (300 s) plus its refetch interval (30 s)
FIRST_KEY_NAME = "first.key.pem"
COORDINATE_BYTES = 32


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _new_key_pem() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def thumbprint(jwk: dict) -> str:
    """The RFC 7638 JWK thumbprint (SHA-256) of a public EC key."""
    members = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return _b64(hashlib.sha256(members.encode()).digest())


@dataclass(frozen=True)
class SigningKey:
    kid: str
    private_key: ec.EllipticCurvePrivateKey
    public_jwk: dict
    created_at: float  # the key file's modification time


def _load(path: Path) -> SigningKey:
    private_key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        raise ValueError("not a P-256 key")
    numbers = private_key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": _b64(numbers.x.to_bytes(COORDINATE_BYTES, "big")),
           "y": _b64(numbers.y.to_bytes(COORDINATE_BYTES, "big"))}
    kid = thumbprint(jwk)
    return SigningKey(kid=kid, private_key=private_key,
                      public_jwk={**jwk, "kid": kid, "use": "sig", "alg": "ES256"},
                      created_at=path.stat().st_mtime)


class TokenKeys:
    """The signing keys in one directory, which is looked at again for added keys on each use."""

    def __init__(self, directory: Path, *, clock: Callable[[], float] = time.time):
        self.directory = Path(directory)
        self._clock = clock
        self._keys: dict[str, SigningKey] = {}  # file name -> key
        self._unusable: dict[str, float] = {}  # file name -> modification time when it failed to load
        self._lock = threading.Lock()

    @classmethod
    def load_or_create(cls, directory: Path, *, clock: Callable[[], float] = time.time) -> "TokenKeys":
        """Every key in ``directory``, first creating one if there is none. A key that cannot be used
        stops the start (``ValueError``)."""
        directory = Path(directory)
        if not any(directory.glob("*.key.pem")):
            create_file_once(directory / FIRST_KEY_NAME, _new_key_pem)
        keys = cls(directory, clock=clock)
        with keys._lock:
            keys._scan(strict=True)
        return keys

    def _scan(self, *, strict: bool) -> None:
        for path in sorted(self.directory.glob("*.key.pem")):
            if path.name in self._keys:
                continue
            try:
                self._keys[path.name] = _load(path)
            except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as e:
                if strict:
                    raise ValueError(
                        f"token signing key {path.name} cannot be used ({type(e).__name__})") from None
                try:
                    mtime = path.stat().st_mtime
                except OSError:  # gone again
                    mtime = 0.0
                if self._unusable.get(path.name) != mtime:  # warn once per version of the file
                    self._unusable[path.name] = mtime
                    log.warning("token signing key %s skipped: cannot be used (%s)", path.name, type(e).__name__)
            else:
                self._unusable.pop(path.name, None)

    def _sorted(self) -> list[SigningKey]:
        self._scan(strict=False)
        return sorted(self._keys.values(), key=lambda k: (k.created_at, k.kid))

    def jwks(self) -> dict:
        with self._lock:
            return {"keys": [dict(k.public_jwk) for k in self._sorted()]}

    def signer(self) -> SigningKey:
        """The newest key every service has had time to fetch; while there is none, the oldest key."""
        with self._lock:
            keys = self._sorted()
            now = self._clock()
            ready = [k for k in keys if now - k.created_at >= NEW_KEY_DELAY_S]
            return ready[-1] if ready else keys[0]
