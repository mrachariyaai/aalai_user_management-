"""A short summary of a user agent ("Firefox on Linux"), to show a person which browser is asking.

The user agent itself is never shown: it is whatever the requester chose to send, and it says
more about their machine than "which browser" needs.
"""
from __future__ import annotations

# The first match wins: Edge, Opera and Samsung Internet also say Chrome, and Chrome says Safari.
BROWSERS = (
    ("Edg/", "Edge"), ("EdgA/", "Edge"), ("EdgiOS/", "Edge"), ("Edge/", "Edge"),
    ("OPR/", "Opera"), ("SamsungBrowser/", "Samsung Internet"),
    ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"),
    ("Chrome/", "Chrome"), ("CriOS/", "Chrome"),
    ("Safari/", "Safari"),
)
# Android also says Linux, iOS says Mac OS X, and ChromeOS says X11.
SYSTEMS = (
    ("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"), ("iPod", "iOS"), ("iPad", "iPadOS"),
    ("CrOS", "ChromeOS"), ("Mac OS X", "macOS"), ("Linux", "Linux"),
)
UNKNOWN = "Unknown browser"


def _first(user_agent: str, names: tuple[tuple[str, str], ...]) -> str | None:
    return next((name for token, name in names if token in user_agent), None)


def browser_summary(user_agent: str | None) -> str:
    """``"Firefox on Linux"``, ``"Chrome"``, ``"A browser on Linux"`` or ``"Unknown browser"``."""
    browser, system = _first(user_agent or "", BROWSERS), _first(user_agent or "", SYSTEMS)
    if browser and system:
        return f"{browser} on {system}"
    if system:
        return f"A browser on {system}"
    return browser or UNKNOWN
