"""DIDs: the platform's own signing DID, identity did:web and did:key forms, and public keys."""
from __future__ import annotations

import base64
import json
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from aalai_common.errors import ValidationFailed
from aalai_common.keys import create_file_once

DID_CONTEXT = "https://www.w3.org/ns/did/v1"
JWS_CONTEXT = "https://w3id.org/security/suites/jws-2020/v1"
COORDINATE_BYTES = 32
MAX_TOKEN_LENGTH = 8192  # far above anything the platform signs
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
P256_MULTICODEC = b"\x80\x24"  # p256-pub (0x1200) as a varint
KEY_PROOF_TYP = "aalai-key-proof+jwt"
KEY_PROOF_MAX_AGE_S, KEY_PROOF_MAX_SKEW_S = 300, 60  # how far iat may lie behind and ahead


def platform_did_for(id_domain: str) -> str:
    return f"did:web:{id_domain}"


def identity_did(id_domain: str, ulid: str) -> str:
    """The did:web of a user or business: the AALAI ID without its prefix."""
    return f"{platform_did_for(id_domain)}:id:{ulid}"


def verification_method(did: str, fragment: str, jwk: dict) -> dict:
    return {"id": f"{did}#{fragment}", "type": "JsonWebKey2020", "controller": did, "publicKeyJwk": jwk}


def _new_key_pem() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _load_or_create_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """The P-256 key at ``path``, first created if there is none; never overwritten."""
    return serialization.load_pem_private_key(create_file_once(path, _new_key_pem), password=None)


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

    def verify(self, token: str, typ: str) -> dict:
        """The payload of a ``typ`` token signed by this DID; ``ValueError`` otherwise.

        Only the signature, algorithm, type, key id and issuer: times are the caller's to check.
        """
        if len(token) > MAX_TOKEN_LENGTH:
            raise ValueError("token is too long")
        try:
            header = jwt.get_unverified_header(token)
            if (header.get("alg"), header.get("typ"), header.get("kid")) != ("ES256", typ, self.key_id):
                raise ValueError("not a token of this type signed by this key")
            return jwt.decode(token, self._key.public_key(), algorithms=["ES256"], issuer=self.did,
                              options={"require": ["iss", "sub", "exp"], "verify_exp": False,
                                       "verify_nbf": False, "verify_iat": False})
        except (jwt.PyJWTError, RecursionError):  # a deeply nested header overflows the parser
            raise ValueError("token rejected") from None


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


def _public_key(jwk: dict) -> ec.EllipticCurvePublicKey:
    """The key of a JWK that ``public_p256_jwk`` has accepted."""
    return ec.EllipticCurvePublicNumbers(
        _coordinate(jwk["x"]), _coordinate(jwk["y"]), ec.SECP256R1()).public_key()


def verify_key_proof(proof, jwk: dict, *, audience: str, subject: str, purpose: str, now: float) -> None:
    """422 ``invalid_key_proof`` unless ``proof`` shows that ``subject`` holds the private half of ``jwk``.

    A compact JWS signed with that key (a key named in its header is ignored), made for this platform,
    this person and this ``purpose``, within the time window around ``now``.
    """
    try:
        if not isinstance(proof, str) or len(proof) > MAX_TOKEN_LENGTH:
            raise ValueError("no proof")
        header = jwt.get_unverified_header(proof)
        if (header.get("alg"), header.get("typ")) != ("ES256", KEY_PROOF_TYP):
            raise ValueError("not a key proof")
        claims = jwt.decode(proof, _public_key(jwk), algorithms=["ES256"],
                            options={"verify_exp": False, "verify_nbf": False, "verify_iat": False,
                                     "verify_aud": False})
        iat = claims.get("iat")
        if (claims.get("aud"), claims.get("sub"), claims.get("purpose")) != (audience, subject, purpose):
            raise ValueError("made for something else")
        if type(iat) is not int or not now - KEY_PROOF_MAX_AGE_S <= iat <= now + KEY_PROOF_MAX_SKEW_S:
            raise ValueError("not made just now")
    except (jwt.PyJWTError, ValueError, RecursionError):
        raise ValidationFailed("invalid_key_proof", "A fresh proof signed with this key is required") from None


def _base58btc(data: bytes) -> str:
    """Base58 (Bitcoin alphabet) of ``data``, which must not start with a zero byte."""
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, digit = divmod(n, 58)
        out = BASE58_ALPHABET[digit] + out
    return out


def did_key_from_jwk(jwk) -> str:
    """The did:key of a public P-256 JWK: multibase base58btc of the multicodec compressed point."""
    jwk = public_p256_jwk(jwk)
    point = _public_key(jwk).public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    return "did:key:z" + _base58btc(P256_MULTICODEC + point)
