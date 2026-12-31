"""The answer of every sign-in and refresh: an access token, and the refresh token in the body or a cookie.

Browser apps take the refresh token as the ``aalai_rt`` cookie, which scripts cannot read and the
browser sends only to the refresh endpoint, and only from AALAI's own sites.
"""
from __future__ import annotations

from typing import Literal

from fastapi import Response
from fastapi.responses import JSONResponse

from .settings import AuthSettings

REFRESH_COOKIE = "aalai_rt"
REFRESH_COOKIE_PATH = "/v1/auth/token"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}  # RFC 6749 §5.1: tokens are never cached
TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}


def _cookie_attributes(settings: AuthSettings) -> dict:
    return {"path": REFRESH_COOKIE_PATH, "httponly": True, "samesite": "Strict", "secure": settings.secure_cookies}


def token_response(*, access_token: str, refresh_token: str, session_id: str, expires_in: int,
                   delivery: Literal["body", "cookie"], settings: AuthSettings, status_code: int = 200,
                   extra: dict | None = None) -> JSONResponse:
    """``extra`` adds fields beside the tokens (e.g. a new device's token); it may not replace one."""
    if delivery not in ("body", "cookie"):
        raise ValueError(f"unknown refresh token delivery {delivery!r}")
    if extra and extra.keys() & TOKEN_FIELDS:
        raise ValueError(f"extra fields may not replace token fields: {sorted(extra.keys() & TOKEN_FIELDS)}")
    body = {**(extra or {}), "access_token": access_token, "token_type": "Bearer", "expires_in": expires_in,
            "session_id": session_id}
    if delivery == "body":
        body["refresh_token"] = refresh_token
    response = JSONResponse(body, status_code=status_code, headers=NO_STORE)
    if delivery == "cookie":
        # Kept for as long as the token can be used without a refresh; the server enforces it too.
        response.set_cookie(REFRESH_COOKIE, refresh_token, max_age=settings.refresh_idle_ttl_s,
                            **_cookie_attributes(settings))
    return response


def clear_refresh_cookie(response: Response, settings: AuthSettings) -> None:
    """Tell the browser to drop the refresh cookie (same name, path and attributes as when set)."""
    response.delete_cookie(REFRESH_COOKIE, **_cookie_attributes(settings))
