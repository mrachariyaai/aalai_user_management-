import base64
import hashlib
import hmac
import stat

import pytest

from aalai_common.config import ServiceSettings
from aalai_common.keys import FieldCipher, LocalKeyManager, blind_index, create_file_once

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))


def _flip(token: str, pos: int) -> str:
    return token[:pos] + ("A" if token[pos] != "A" else "B") + token[pos + 1:]


def test_field_cipher_roundtrip_and_aad_binding():
    cipher = FieldCipher(KEY)
    token = cipher.encrypt("user@example.com", aad="identifier:idn_1")
    assert token.startswith("v1.") and "example" not in token
    assert cipher.decrypt(token, aad="identifier:idn_1") == "user@example.com"
    raw = base64.urlsafe_b64decode(token[3:] + "=" * (-len(token[3:]) % 4))
    assert len(raw) == 12 + len("user@example.com") + 16  # nonce, ciphertext, GCM tag
    assert cipher.encrypt("user@example.com", aad="identifier:idn_1") != token  # fresh nonce
    with pytest.raises(ValueError):
        cipher.decrypt(token, aad="identifier:idn_2")


def test_field_cipher_rejects_tampering_and_wrong_key():
    cipher = FieldCipher(KEY)
    token = cipher.encrypt("+919876543210", aad="a")
    with pytest.raises(ValueError):
        FieldCipher(OTHER_KEY).decrypt(token, aad="a")
    bad = [_flip(token, 3), _flip(token, len(token) // 2), token[:-1], token + "A", token + "!",
           "v2." + token[3:], token[3:], "v1.", "v1.AAAA", "v1.é", ""]
    for t in bad:
        with pytest.raises(ValueError):
            cipher.decrypt(t, aad="a")


def test_blind_index_is_stable_and_key_dependent():
    a = blind_index(KEY, "user@example.com")
    assert a == blind_index(KEY, "user@example.com")
    assert a == hmac.new(KEY, b"user@example.com", hashlib.sha256).hexdigest()
    assert a != blind_index(OTHER_KEY, "user@example.com")
    assert a != blind_index(KEY, "other@example.com")


def test_key_manager_creates_once_with_0600_and_never_overwrites(tmp_path):
    path = ServiceSettings(service_name="probe", port=0, keys_dir=tmp_path / "keys").master_key_path
    assert path == tmp_path / "keys" / "master.key"
    first = LocalKeyManager.load_or_create(path)
    data = path.read_bytes()
    assert len(data) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    second = LocalKeyManager.load_or_create(path)
    assert path.read_bytes() == data
    assert second.derive("x") == first.derive("x")
    assert [p.name for p in path.parent.iterdir()] == ["master.key"]  # no temporary files left

    path.write_bytes(b"short")
    with pytest.raises(ValueError):
        LocalKeyManager.load_or_create(path)
    assert path.read_bytes() == b"short"  # a damaged key is reported, not replaced


def test_create_file_once_creates_with_0600_and_never_overwrites(tmp_path):
    path = tmp_path / "sub" / "a.key"
    calls = []

    def make(data):
        def _make():
            calls.append(data)
            return data
        return _make

    assert create_file_once(path, make(b"first")) == b"first"
    assert path.read_bytes() == b"first"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert create_file_once(path, make(b"second")) == b"first"
    assert calls == [b"first"]  # make is not called for an existing file
    assert path.read_bytes() == b"first"
    assert [p.name for p in path.parent.iterdir()] == ["a.key"]  # no temporary files left


def test_create_file_once_returns_the_winner_of_a_race(tmp_path):
    path = tmp_path / "a.key"

    def make():
        path.write_bytes(b"theirs")  # another starter creates it while we are still writing
        return b"ours"

    assert create_file_once(path, make) == b"theirs"
    assert path.read_bytes() == b"theirs"
    assert [p.name for p in tmp_path.iterdir()] == ["a.key"]


def test_derive_separates_purposes(tmp_path):
    path = tmp_path / "master.key"
    manager = LocalKeyManager.load_or_create(path)
    a, b = manager.derive("a"), manager.derive("b")
    assert a != b and len(a) == len(b) == 32
    # HKDF-SHA256 with the platform salt, spelled out so stored data stays decryptable
    prk = hmac.new(b"aalai-platform-v1", path.read_bytes(), hashlib.sha256).digest()
    assert a == hmac.new(prk, b"a\x01", hashlib.sha256).digest()
