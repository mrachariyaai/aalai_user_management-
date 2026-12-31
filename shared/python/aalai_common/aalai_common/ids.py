"""Identifiers: a 3-letter type prefix plus a ULID (e.g. ``usr_01J...``)."""
from __future__ import annotations

import os
import re
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_PREFIX_RE = re.compile(r"^[a-z]{3}$")
_ID_RE = re.compile(r"^([a-z]{3})_([0-9A-HJKMNP-TV-Z]{26})$")


def _encode(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def new_ulid() -> str:
    """26-char Crockford base32 ULID: 48-bit millisecond time + 80 random bits."""
    millis = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    return _encode(millis, 10) + _encode(rand, 16)


def new_id(prefix: str) -> str:
    if not isinstance(prefix, str) or not _PREFIX_RE.match(prefix):
        raise ValueError(f"id prefix must be 3 lowercase letters, got {prefix!r}")
    return f"{prefix}_{new_ulid()}"


def is_valid_id(value: str, prefix: str | None = None) -> bool:
    if not isinstance(value, str):
        return False
    m = _ID_RE.match(value)
    if not m:
        return False
    return prefix is None or m.group(1) == prefix
