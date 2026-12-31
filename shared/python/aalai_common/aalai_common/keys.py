"""Encryption of account data at rest: the local master key, field encryption, blind indexes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import tempfile
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32
NONCE_BYTES = 12
HKDF_SALT = b"aalai-platform-v1"
TOKEN_PREFIX = "v1."


def create_file_once(path: Path, make: Callable[[], bytes]) -> bytes:
    """Return the bytes of the file at ``path``, first creating it (mode 0600) if there is none.

    An existing file is never overwritten. ``make()`` is written aside and then linked into
    place, so services starting together all read one complete file.
    """
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")  # mode 0600
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(make())
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass  # another process created it first: use that one
        finally:
            os.unlink(tmp)
    return path.read_bytes()


class LocalKeyManager:
    """A master key held in a local file; every use gets its own key derived from it."""

    def __init__(self, master_key: bytes):
        if len(master_key) != KEY_BYTES:
            raise ValueError(f"the master key must be {KEY_BYTES} bytes")
        self._master = master_key

    @classmethod
    def load_or_create(cls, path: Path) -> "LocalKeyManager":
        """Read the key at ``path``, first creating it if there is none (see ``create_file_once``)."""
        return cls(create_file_once(path, lambda: os.urandom(KEY_BYTES)))

    def derive(self, purpose: str) -> bytes:
        hkdf = HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=HKDF_SALT, info=purpose.encode())
        return hkdf.derive(self._master)


class FieldCipher:
    """AES-256-GCM for single database fields; ``aad`` binds a value to where it is stored."""

    def __init__(self, key: bytes):
        if len(key) != KEY_BYTES:
            raise ValueError(f"the field key must be {KEY_BYTES} bytes")
        self._aead = AESGCM(key)

    def encrypt(self, plaintext: str, *, aad: str) -> str:
        nonce = os.urandom(NONCE_BYTES)
        sealed = nonce + self._aead.encrypt(nonce, plaintext.encode(), aad.encode())
        return TOKEN_PREFIX + _b64(sealed)

    def decrypt(self, token: str, *, aad: str) -> str:
        if not token.startswith(TOKEN_PREFIX):
            raise ValueError("unsupported ciphertext format")
        body = token[len(TOKEN_PREFIX):]
        sealed = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        # the decoder skips stray characters and spare bits: accept only the exact encoding
        if _b64(sealed) != body or len(sealed) <= NONCE_BYTES:
            raise ValueError("malformed ciphertext")
        try:
            return self._aead.decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], aad.encode()).decode()
        except InvalidTag:
            raise ValueError("ciphertext cannot be decrypted with this key and context") from None


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def blind_index(key: bytes, value: str) -> str:
    """Keyed digest used to find an encrypted value by equality without storing it in clear."""
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()
