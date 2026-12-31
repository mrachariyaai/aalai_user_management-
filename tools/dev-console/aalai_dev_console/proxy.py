"""Check one console call and send it to a service, signed as the chosen caller, or to the gateway
with a signed-in person's access token.

Paths, bodies and replies may be personal test data: nothing here logs them, and no error quotes
them.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import unquote, urlencode

import httpx

from aalai_common.errors import AalaiError, ValidationFailed
from aalai_common.service_auth import ServiceSigner

GATEWAY = "gateway"
PATH_PREFIXES = ("/v1/", "/internal/v1/", "/.well-known/", "/id/")


def _invalid_path() -> ValidationFailed:
    return ValidationFailed("invalid_path",
                            "The path must be a plain service path under " + ", ".join(PATH_PREFIXES))


def _has_control_characters(value: str) -> bool:
    return any(c < " " or "\x7f" <= c <= "\x9f" for c in value)


def check_path(path: str) -> None:
    """422 ``invalid_path`` unless ``path`` can only reach the path it spells on the target service."""
    # "#" would cut the path short on the wire, after it had been checked.
    if _has_control_characters(path) or "\\" in path or "#" in path:
        raise _invalid_path()
    try:
        path.encode()
    except UnicodeEncodeError:  # a lone surrogate cannot be sent
        raise _invalid_path() from None
    route = path.split("?", 1)[0]
    if not route.startswith(PATH_PREFIXES):
        raise _invalid_path()
    for spelling in (route, unquote(route)):  # services decode %2e before they route
        if ("//" in spelling or "\\" in spelling or _has_control_characters(spelling)
                or any(segment in (".", "..") for segment in spelling.split("/"))):
            raise _invalid_path()


def service_token(caller: str, keys_dir: Path, audience: str) -> str:
    try:
        signer = ServiceSigner(caller, keys_dir)
    except FileNotFoundError:
        raise ValidationFailed("missing_dev_key",
                               "No dev key for this caller; run scripts/gen_service_keys.py") from None
    return signer.token(audience)


def send(client: httpx.Client, base_url: str, *, method: str, path: str, body: dict | None,
         token: str | None, form: dict[str, str] | None = None) -> dict:
    """The service's answer as data, whatever its status; 502 if there is no answer.

    ``form`` is sent form-encoded, as the OAuth token endpoint takes it; else ``body`` as JSON.
    """
    headers, content = {}, None
    if body is not None:
        headers["Content-Type"] = "application/json"
        content = json.dumps(body).encode()  # ASCII escapes: any typed value can be sent
    elif form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            content = urlencode(form).encode()
        except UnicodeEncodeError:  # a lone surrogate cannot be sent
            raise ValidationFailed("invalid_form", "A form value cannot be sent") from None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    started = time.perf_counter()
    try:
        resp = client.request(method, base_url + path, content=content, headers=headers)
    except httpx.InvalidURL:  # e.g. too long
        raise _invalid_path() from None
    except httpx.HTTPError:
        raise AalaiError("upstream_unreachable", "The service did not answer", status=502) from None
    elapsed_ms = round((time.perf_counter() - started) * 1000)
    try:
        reply = resp.json()
    except ValueError:
        reply = resp.text
    return {"status": resp.status_code, "body": reply, "elapsed_ms": elapsed_ms}
