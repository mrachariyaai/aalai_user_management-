"""DIDs: the platform's own signing DID, identity did:web forms and published encryption keys."""
from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from aalai_common.errors import ValidationFailed

DID_CONTEXT = "https://www.w3.org/ns/did/v1"
JWS_CONTEXT = "https://w3id.org/security/suites/jws-2020/v1"
COORDINATE_BYTES = 32


def platform_did_for(id_domain: str) -> str:
    return f"did:web:{id_domain}"


def identity_did(id_domain: str, ulid: str) -> str:
    """The did:web of a user or business: the AALAI ID without its prefix."""
    return f"{platform_did_for(id_domain)}:id:{ulid}"


def verification_method(did: str, fragment: str, jwk: dict) -> dict:
    return {"id": f"{did}#{fragment}", "type": "JsonWebKey2020", "controller": did, "publicKeyJwk": jwk}


def _load_or_create_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """Read the P-256 key at ``path``, first creating it (mode 0600) if there is none.

    As for the master key: an existing file is never overwritten, and the key is written aside
    and then linked into place, so services starting together all read one complete key.
    """
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")  # mode 0600
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(pem)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass  # another process created it first: use that one
        finally:
            os.unlink(tmp)
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


class PlatformDid:
    """The AALAI platform's own DID and the key it signs with."""

    def __init__(self, keys_dir: Path, id_domain: str):
        self.did = platform_did_for(id_domain)
        self.key_id = f"{self.did}#vc-1"
        self._key = _load_or_create_key(Path(keys_dir) / "identity" / "platform-did.key.pem")

    def document(self) -> dict:
        jwk = json.loads(ECAlgorithm.to_jwk(self._key.public_key()))
        return {"@context": [DID_CONTEXT, JWS_CONTEXT], "id": self.did,
                "verificationMethod": [verification_method(self.did, "vc-1", jwk)],
                "assertionMethod": [self.key_id]}

    def sign(self, payload: dict, typ: str) -> str:
        return jwt.encode(payload, self._key, algorithm="ES256", headers={"typ": typ, "kid": self.key_id})


def _coordinate(value) -> int:
    if not isinstance(value, str):
        raise ValueError("coordinate is not a string")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) != COORDINATE_BYTES:
        raise ValueError("coordinate has the wrong length")
    return int.from_bytes(raw, "big")


def public_p256_jwk(jwk) -> dict:
    """The public members of a P-256 public JWK; anything else (a private key above all) is refused."""
    try:
        if not isinstance(jwk, dict) or "d" in jwk or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            raise ValueError("not a public P-256 key")
        x, y = _coordinate(jwk.get("x")), _coordinate(jwk.get("y"))
        ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()  # the point is on the curve
    except ValueError:
        raise ValidationFailed("invalid_key", "A public P-256 JWK is required") from None
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}
