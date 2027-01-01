"""Gateway app. Run with ``python -m aalai_gateway.main``.

A plain FastAPI app (not ``create_service``): it has no database and no outbox, and the
services behind it do their own auditing.
"""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Callable

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.concurrency import run_in_threadpool

from aalai_common.app import load_settings
from aalai_common.config import ServiceDirectory, ServiceSettings
from aalai_common.errors import NotFound, RateLimited, install_error_handlers
from aalai_common.kv import KV, RedisKV
from aalai_common.observability import RequestContextMiddleware, configure_logging

from . import SERVICE_NAME, __version__
from .proxy import forward
from .ratelimit import ALL_LIMIT, OTP_LIMIT, FixedWindowLimiter, bucket_limits
from .routes import ROUTES, is_forbidden_path, resolve

PORTAL_ORIGINS = [f"http://{host}:{port}" for host in ("localhost", "127.0.0.1") for port in range(3100, 3104)]
ALLOWED_HEADERS = ["authorization", "content-type", "x-aalai-tenant", "x-request-id", "traceparent",
                   "idempotency-key"]
EXPOSED_HEADERS = ["x-request-id", "retry-after"]
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


class GatewaySettings(BaseSettings):
    """``AALAI_GATEWAY_*``: JSON values, e.g. ``AALAI_GATEWAY_EXTRA_ROUTES='[["/v1/probe","probe"]]'``."""

    model_config = SettingsConfigDict(env_prefix="AALAI_GATEWAY_", extra="ignore")

    extra_routes: list[tuple[str, str]] = []
    cors_origins: list[str] = PORTAL_ORIGINS
    upstream_timeout_s: float = 30.0
    readiness_timeout_s: float = 2.0
    # Requests per client IP in each 60 s window. Outside prod they may change (the E2E stack raises them).
    rate_limit_all: int = ALL_LIMIT
    rate_limit_otp: int = OTP_LIMIT


RATE_LIMIT_SETTINGS = ("rate_limit_all", "rate_limit_otp")


def check_rate_limits(env: str, gw: GatewaySettings) -> None:
    """Prod runs the default rate limits. A changed one there fails start-up rather than being ignored: prod never
    runs with limits other than the ones its operator set."""
    if env != "prod":
        return
    for name in RATE_LIMIT_SETTINGS:
        default = GatewaySettings.model_fields[name].default
        if getattr(gw, name) != default:
            raise ValueError(f"AALAI_GATEWAY_{name.upper()} cannot be changed in prod: it stays {default} requests "
                             "a minute per client IP")


def build_app(settings: ServiceSettings, *, gateway: GatewaySettings | None = None, kv: KV | None = None,
              transport: httpx.AsyncBaseTransport | None = None,
              clock: Callable[[], float] = time.time) -> FastAPI:
    gw = gateway or GatewaySettings()
    check_rate_limits(settings.env, gw)
    directory = ServiceDirectory.load(settings.services_file)
    routes = list(ROUTES) + [tuple(r) for r in gw.extra_routes]
    upstreams = sorted({svc for _, svc in routes})
    for svc in upstreams:
        if svc not in directory.names():
            raise ValueError(f"route target {svc!r} is not in the service directory")
    limiter = FixedWindowLimiter(kv or RedisKV(settings.redis_url, prefix="aalai:gateway:"), clock=clock,
                                 limits=bucket_limits(gw.rate_limit_all, gw.rate_limit_otp))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.http = httpx.AsyncClient(transport=transport, follow_redirects=False,
                                           timeout=httpx.Timeout(gw.upstream_timeout_s, connect=5.0))
        try:
            yield
        finally:
            await app.state.http.aclose()

    app = FastAPI(title="AALAI Gateway", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings, app.state.directory, app.state.routes = settings, directory, routes
    install_error_handlers(app)
    app.add_middleware(RequestContextMiddleware, service_name=SERVICE_NAME, trust_forwarded_for=False)
    app.add_middleware(CORSMiddleware, allow_origins=gw.cors_origins, allow_credentials=True,
                       allow_methods=METHODS, allow_headers=ALLOWED_HEADERS, expose_headers=EXPOSED_HEADERS)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz(request: Request):
        http: httpx.AsyncClient = request.app.state.http

        async def probe(svc: str) -> str:
            try:
                r = await http.get(directory.url(svc) + "/healthz", timeout=gw.readiness_timeout_s)
                return "up" if r.status_code == 200 else "down"
            except httpx.HTTPError:
                return "down"

        states = await asyncio.gather(*(probe(s) for s in upstreams))
        return {"status": "ok", "services": dict(zip(upstreams, states))}

    @app.api_route("/{path:path}", methods=METHODS)
    async def proxy(request: Request):
        path = request.url.path
        retry = await run_in_threadpool(limiter.check, request.state.ctx.ip or "unknown", path)
        if retry is not None:
            raise RateLimited("rate_limited", "Too many requests", details={"retry_after": retry})
        service = None if is_forbidden_path(path) else resolve(path, routes)
        if service is None:
            raise NotFound("not_found", "Not found")
        return await forward(request, service, directory.url(service), request.app.state.http)

    return app


def main() -> None:
    import uvicorn

    settings = load_settings(SERVICE_NAME)
    configure_logging(SERVICE_NAME)
    # The gateway is the edge: never let uvicorn rewrite the client address from X-Forwarded-For.
    uvicorn.run(build_app(settings), host=settings.host, port=settings.port, log_config=None,
                proxy_headers=False)


if __name__ == "__main__":
    main()
