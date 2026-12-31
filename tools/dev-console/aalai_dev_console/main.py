"""The dev console app. Run with ``python -m aalai_dev_console.main``.

It holds the dev service keys and calls services as any of them, so it runs only in dev or test,
listens only on loopback, and answers only requests addressed to a loopback name.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aalai_common.config import REPO_ROOT, ServiceDirectory
from aalai_common.errors import AalaiError, Forbidden, ValidationFailed, error_response, install_error_handlers

from . import __version__, features
from .proxy import GATEWAY, check_path, send, service_token
from .settings import DevConsoleSettings

STATIC_DIR = Path(__file__).parent / "static"
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
UPSTREAM_TIMEOUT_S = 10.0
HEALTH_TIMEOUT_S = 1.0
BEARER = re.compile(r"[A-Za-z0-9\-._~+/]+=*")  # RFC 6750 b64token: nothing that could split a header
MAX_BEARER_LENGTH = 4096
# No other page may frame the console (a click there would act with its keys), and the browser
# holds the page to its own assets.
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class CallBody(BaseModel):
    target: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str
    body: dict | None = None
    form: dict[str, str] | None = None  # sent form-encoded instead of a JSON body (the OAuth token endpoint)
    caller: str | None = Field(None, alias="as")
    bearer: str | None = None  # a signed-in person's access token, for the gateway only; never logged


def _host_name(request: Request) -> str | None:
    try:
        return urlsplit("//" + request.headers.get("host", "")).hostname
    except ValueError:
        return None


def check_bearer(body: CallBody) -> None:
    """A person's token goes only to the public edge, alone, and only if it is a token. Errors never quote it."""
    if body.caller is not None:
        raise ValidationFailed("bearer_with_service_token", "Send a bearer token or act as a service, not both")
    if body.target != GATEWAY:
        raise ValidationFailed("bearer_only_via_gateway", "A bearer token is sent only through the gateway")
    if len(body.bearer) > MAX_BEARER_LENGTH or not BEARER.fullmatch(body.bearer):
        raise ValidationFailed("invalid_bearer", "The bearer token is not a token")


def build_app(settings: DevConsoleSettings, *, transport: httpx.BaseTransport | None = None) -> FastAPI:
    if settings.env == "prod":
        raise RuntimeError("the dev console runs only in dev or test")
    if settings.host not in LOOPBACK_HOSTS:
        raise RuntimeError("the dev console listens only on loopback: " + ", ".join(LOOPBACK_HOSTS))
    directory = ServiceDirectory.load(settings.services_file)
    urls = {name: directory.url(name) for name in directory.names()}
    urls[GATEWAY] = settings.gateway_url.rstrip("/")
    # trust_env=False: an HTTP proxy from the environment must never see these calls or tokens.
    client = httpx.Client(transport=transport, timeout=UPSTREAM_TIMEOUT_S, trust_env=False)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        client.close()

    app = FastAPI(title="AALAI Dev Console", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    install_error_handlers(app)
    unhandled_error = app.exception_handlers[Exception]

    # A 500 is answered outside every middleware, so it needs the headers added here.
    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        response = await unhandled_error(request, exc)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.middleware("http")
    async def guard(request: Request, call_next):
        response = refusal(request) or await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    def refusal(request: Request):
        # Another web page open in the same browser must not be able to drive the console: the
        # Host check stops DNS rebinding, and requiring JSON forces a cross-origin preflight.
        if _host_name(request) not in LOOPBACK_HOSTS:
            return error_response(request, Forbidden("host_not_allowed", "Use a loopback address"))
        media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if request.method == "POST" and media_type != "application/json":
            return error_response(request, AalaiError("json_required", "Send application/json", status=415))
        return None

    @app.get("/")
    def page():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/api/version")
    def version():
        return {"platform": (REPO_ROOT / "VERSION").read_text().strip(), "console": __version__}

    @app.get("/api/features")
    def built_features():
        try:
            return features.parse(settings.features_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            raise AalaiError("features_unavailable", "FEATURES.md cannot be read", status=503) from None

    @app.get("/api/services")
    def services():
        def probe(item: tuple[str, str]) -> dict:
            name, url = item
            try:
                healthy = client.get(url + "/healthz", timeout=HEALTH_TIMEOUT_S).status_code == 200
            except (httpx.HTTPError, httpx.InvalidURL):
                healthy = False
            return {"name": name, "url": url, "healthy": healthy}

        with ThreadPoolExecutor(max_workers=len(urls)) as pool:
            return list(pool.map(probe, urls.items()))

    @app.post("/api/call")
    def call(body: CallBody):
        if body.target not in urls:
            raise ValidationFailed("unknown_target", "The target is not in the service directory")
        if body.body is not None and body.form is not None:
            raise ValidationFailed("body_and_form", "Send a JSON body or a form, not both")
        if body.bearer is not None:
            check_bearer(body)
        token = body.bearer
        if body.caller is not None:
            if body.caller not in directory.names():
                raise ValidationFailed("unknown_caller", "The caller is not in the service directory")
            if body.target == GATEWAY:
                raise ValidationFailed("no_service_token_via_gateway",
                                       "Service tokens are never sent through the gateway")
        check_path(body.path)
        if body.caller is not None:
            token = service_token(body.caller, settings.keys_dir, body.target)
        return send(client, urls[body.target], method=body.method, path=body.path, body=body.body,
                    form=body.form, token=token)

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


def main() -> None:
    import uvicorn

    settings = DevConsoleSettings()
    # uvicorn's own logging only: request lines for the console, never bodies or upstream URLs.
    uvicorn.run(build_app(settings), host=settings.host, port=settings.port, proxy_headers=False)


if __name__ == "__main__":
    main()
