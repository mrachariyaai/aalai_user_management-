"""One spelling per email address and mobile number, and how to show them masked.

Errors never quote the value: it is personal data and error text ends up in logs.
"""
from __future__ import annotations

import re
from typing import Literal

IdentifierType = Literal["email", "mobile"]

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_EMAIL_MAX = 254
_MOBILE_SEPARATORS = re.compile(r"[ \-().]")
_INDIAN_MOBILE = re.compile(r"0?([6-9][0-9]{9})")
_E164 = re.compile(r"\+[1-9][0-9]{7,14}")  # [0-9], not \d: other digit scripts would be new spellings


def normalize_identifier(type: IdentifierType, value: str) -> str:
    if type == "email":
        email = value.strip().lower()
        if len(email) > _EMAIL_MAX or not _EMAIL.fullmatch(email):
            raise ValueError("invalid email address")
        return email
    if type == "mobile":
        number = _MOBILE_SEPARATORS.sub("", value.strip())
        if number.startswith("00"):
            number = "+" + number[2:]
        national = _INDIAN_MOBILE.fullmatch(number)
        if national:
            number = "+91" + national.group(1)
        if not _E164.fullmatch(number):
            raise ValueError("invalid mobile number")
        return number
    raise ValueError("unknown identifier type")


def mask_identifier(type: IdentifierType, normalized: str) -> str:
    """``r***@example.com`` or ``+91******3210``, from an already normalised value."""
    if type == "email":
        local, _, domain = normalized.partition("@")
        return f"{local[:1]}***@{domain}"
    return f"{normalized[:3]}******{normalized[-4:]}"
