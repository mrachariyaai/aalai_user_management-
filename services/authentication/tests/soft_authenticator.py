"""A software passkey for tests: a browser and a platform authenticator in one.

``create`` and ``get`` take the JSON options the server sent and return the JSON credential a
page posts back. Each credential is a P-256 key (COSE EC2, ES256) with attestation ``none``.
The RP ID and origin it claims are its own, as a browser's are; tests may override either per
ceremony to play a phishing page or a confused client.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

UP, UV, AT = 0x01, 0x04, 0x40  # authenticator data flags: user present, user verified, attested data
AAGUID = bytes(16)  # attestation "none" carries no authenticator model


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftAuthenticator:
    def __init__(self, rp_id: str, origin: str):
        self.rp_id = rp_id
        self.origin = origin
        self.credentials: dict[bytes, dict] = {}  # credential id -> key, user handle, sign count

    def _client_data(self, type: str, challenge: str, origin: str | None) -> bytes:
        return json.dumps({"type": type, "challenge": challenge, "origin": origin or self.origin,
                           "crossOrigin": False}).encode()

    def _auth_data(self, rp_id: str | None, flags: int, sign_count: int, attested: bytes = b"") -> bytes:
        return (hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags])
                + struct.pack(">I", sign_count) + attested)

    def create(self, options: dict, *, user_verified: bool = True, origin: str | None = None,
               rp_id: str | None = None) -> dict:
        """A new credential for ``options`` (``navigator.credentials.create``), as its JSON."""
        excluded = {unb64url(c["id"]) for c in options.get("excludeCredentials", [])}
        if excluded & self.credentials.keys():
            raise ValueError("InvalidStateError: this authenticator holds a credential the options exclude")
        key = ec.generate_private_key(ec.SECP256R1())
        point = key.public_key().public_numbers()
        cose_key = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")})
        credential_id = os.urandom(32)
        attested = AAGUID + struct.pack(">H", len(credential_id)) + credential_id + cose_key
        auth_data = self._auth_data(rp_id, UP | AT | (UV if user_verified else 0), 0, attested)
        self.credentials[credential_id] = {"key": key, "user_handle": unb64url(options["user"]["id"]), "sign_count": 0}
        return {
            "id": b64url(credential_id), "rawId": b64url(credential_id), "type": "public-key",
            "response": {
                "clientDataJSON": b64url(self._client_data("webauthn.create", options["challenge"], origin)),
                "attestationObject": b64url(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})),
                "transports": ["internal", "hybrid"],
            },
            "authenticatorAttachment": "platform", "clientExtensionResults": {},
        }

    def get(self, options: dict, *, sign_count: int | None = None, origin: str | None = None,
            rp_id: str | None = None, user_verified: bool = True, credential_id: bytes | None = None) -> dict:
        """An assertion for ``options`` (``navigator.credentials.get``), as its JSON.

        With no ``allowCredentials`` the newest credential answers (a discoverable one).
        ``sign_count`` is the counter to report; by default the last one plus one.
        """
        allowed = [unb64url(c["id"]) for c in options.get("allowCredentials", [])]
        credential_id = credential_id or [c for c in allowed or self.credentials if c in self.credentials][-1]
        held = self.credentials[credential_id]
        held["sign_count"] = held["sign_count"] + 1 if sign_count is None else sign_count
        auth_data = self._auth_data(rp_id, UP | (UV if user_verified else 0), held["sign_count"])
        client_data = self._client_data("webauthn.get", options["challenge"], origin)
        signature = held["key"].sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "id": b64url(credential_id), "rawId": b64url(credential_id), "type": "public-key",
            "response": {
                "clientDataJSON": b64url(client_data), "authenticatorData": b64url(auth_data),
                "signature": b64url(signature), "userHandle": b64url(held["user_handle"]),
            },
            "authenticatorAttachment": "platform", "clientExtensionResults": {},
        }
