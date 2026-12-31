"""Public path prefix -> owning service. The longest matching prefix wins."""
from __future__ import annotations

from typing import Sequence

_TABLE: dict[str, tuple[str, ...]] = {
    "authentication": ("/v1/users/register", "/v1/auth", "/v1/oauth",
                       "/.well-known/openid-configuration", "/.well-known/jwks.json"),
    "user-profile": ("/v1/users",),
    "identity": ("/v1/identity", "/v1/dependents", "/v1/agents", "/v1/applications", "/id/",
                 "/.well-known/did.json"),
    "business-profile": ("/v1/businesses",),
    "tenancy": ("/v1/tenants",),
    "authorization": ("/v1/roles", "/v1/permissions"),
    "consent": ("/v1/consents", "/v1/consent-policies"),
    "data-vault": ("/v1/vault",),
    "universal-access": ("/v1/r", "/v1/vibe-in", "/v1/widget", "/v1/resources"),
    "notifications": ("/v1/notifications",),
    "events": ("/v1/events", "/v1/webhooks"),
    "audit": ("/v1/audit", "/v1/security-events"),
}

ROUTES: list[tuple[str, str]] = [(prefix, svc) for svc, prefixes in _TABLE.items() for prefix in prefixes]


def _matches(prefix: str, path: str) -> bool:
    """Prefixes match whole path segments: ``/v1/r`` matches ``/v1/r/x`` but not ``/v1/roles``.

    A ``:`` also ends a segment, for custom methods such as ``/v1/consents:search``.
    """
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/") or path.startswith(prefix + ":")


def resolve(path: str, routes: Sequence[tuple[str, str]] = ROUTES) -> str | None:
    best: tuple[str, str] | None = None
    for prefix, svc in routes:
        if _matches(prefix, path) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, svc)
    return best[1] if best else None


def is_forbidden_path(path: str) -> bool:
    """Internal APIs are never reachable from outside, however the path is spelled."""
    segments = path.split("/")
    return any(seg.lower() == "internal" or seg in (".", "..") for seg in segments)
