"""What a person may put in their account. Each rule returns the value to store. A refusal never quotes the
value: it is account data."""
from __future__ import annotations

import re
import unicodedata
import zoneinfo

from aalai_common.errors import ValidationFailed

CHANNELS = ("in_app", "email", "sms", "whatsapp", "push")
CATEGORIES = ("security", "transactional", "marketing")
OPTIONAL_CATEGORIES = ("transactional", "marketing")  # design §10: security notices always deliver

# Refused anywhere in a display name: controls (Cc), surrogates (Cs), private-use characters (Co), line and paragraph
# separators (Zl, Zp) and invisible format characters (Cf: direction controls, the BOM, zero-width space...), except
# ZWNJ and ZWJ, which names need. Refused too: the Hangul fillers, letters (Lo) that show nothing, and the 66
# noncharacters, which are never text. Other unassigned characters (Cn) are kept: Python 3.10 knows Unicode 13, so a
# character assigned since, a new emoji for one, reads as unassigned. A name also needs a letter or digit, so that it
# cannot be blank to the eye.
_REFUSED_CATEGORIES = ("Cc", "Cs", "Co", "Cf", "Zl", "Zp")
_JOINERS = ("\u200c", "\u200d")
_HANGUL_FILLERS = ("\u115f", "\u1160", "\u3164", "\uffa0")
_LANGUAGE = re.compile(r"[A-Za-z]{2,3}(-[A-Za-z]{4})?(-([A-Za-z]{2}|[0-9]{3}))?")
_TIME = re.compile(r"([01]\d|2[0-3]):[0-5]\d", re.ASCII)
# zoneinfo lists every time-zone file it finds. Two are no place's time: "localtime", the system's link to the
# machine's own zone, and "Factory", IANA's placeholder. Everything else it lists is an IANA zone or link.
_NOT_PLACES = frozenset({"localtime", "Factory"})


def _time_zones(listed) -> frozenset[str]:
    zones = frozenset(listed) - _NOT_PLACES
    if not zones:  # no database: every time zone would be refused
        raise RuntimeError("No time-zone database: install the tzdata package (the system's, or tzdata from PyPI)")
    return zones


_TIMEZONES = _time_zones(zoneinfo.available_timezones())


def _refused_in_a_name(c: str) -> bool:
    point = ord(c)
    return ((unicodedata.category(c) in _REFUSED_CATEGORIES and c not in _JOINERS) or c in _HANGUL_FILLERS
            or 0xFDD0 <= point <= 0xFDEF or (point & 0xFFFE) == 0xFFFE)  # the last two: the noncharacters


def display_name(value: str) -> str:
    name = unicodedata.normalize("NFC", value.strip())
    if (not 1 <= len(name) <= 100 or any(_refused_in_a_name(c) for c in name)
            or not any(unicodedata.category(c)[0] in "LN" for c in name)):
        raise ValidationFailed("invalid_display_name", "A display name is 1 to 100 characters with a letter or"
                               " digit, without control, line-break, invisible or private-use characters")
    return name


def language_tag(value: str) -> str:
    if not isinstance(value, str) or not _LANGUAGE.fullmatch(value):
        raise ValidationFailed("invalid_language", "A language is a tag such as en, ta-IN or zh-Hant-TW")
    language, *rest = value.split("-")
    # Of the parts after the language, only a script has four characters.
    return "-".join([language.lower(), *(part.title() if len(part) == 4 else part.upper() for part in rest)])


def channels(value: list) -> list[str]:
    if (not isinstance(value, list) or not 1 <= len(value) <= len(CHANNELS)
            or any(channel not in CHANNELS for channel in value) or len(set(value)) != len(value)):
        raise ValidationFailed("invalid_channels", "Channels are one or more of " + ", ".join(CHANNELS)
                               + ", each once")
    return list(value)


def quiet_hours(value: dict | None) -> dict | None:
    """``None`` turns quiet hours off. A start after the end is a night that crosses midnight."""
    if value is None:
        return None
    if set(value) == {"start", "end", "timezone"} and all(isinstance(part, str) for part in value.values()):
        start, end, timezone = value["start"], value["end"], value["timezone"]
        if _TIME.fullmatch(start) and _TIME.fullmatch(end) and start != end and timezone in _TIMEZONES:
            return {"start": start, "end": end, "timezone": timezone}
    raise ValidationFailed("invalid_quiet_hours",
                           "Quiet hours are a start and a different end as HH:MM, and a time zone name")


def opt_outs(value: list) -> list[str]:
    if isinstance(value, list):
        if "security" in value:
            raise ValidationFailed("security_always_delivered", "Security notices cannot be turned off")
        if all(category in OPTIONAL_CATEGORIES for category in value) and len(set(value)) == len(value):
            return [category for category in CATEGORIES if category in value]
    raise ValidationFailed("invalid_opt_outs", "Opt-outs are " + " or ".join(OPTIONAL_CATEGORIES)
                           + ", each once")
