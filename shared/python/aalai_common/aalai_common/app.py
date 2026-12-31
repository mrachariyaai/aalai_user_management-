"""``create_service``: the one way an AALAI service is assembled."""
from __future__ import annotations

import logging
import os
import threading
from contextlib import asynccontextmanager
from typing import Callable, Iterable
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse

from .access import AuthzClient, ServiceAuthz, install_access_openapi
from .audit_middleware import RequestAuditMiddleware
from .config import ServiceDirectory, ServiceSettings
from .db import Database
from .errors import install_error_handlers
from .events import EventsPublisher
from .http import ServiceClient
from .kv import KV, RedisKV
from .observability import RequestContextMiddleware, configure_logging, metrics_router
from .outbox import BackgroundLoop, OutboxRelay
from .service_auth import ServiceKeyRegistry, ServiceSigner, ServiceVerifier
from .subscriber import subscriber_router
from .tokens import JwksCache, SessionRevocations, TokenVerifier

log = logging.getLogger("aalai.app")
PLATFORM_AUDIENCE = "aalai-platform"


def get_db(request: Request) -> Database:
    return request.app.state.db


def _default_verifier(settings: ServiceSettings, directory: ServiceDirectory, shared_kv: KV) -> TokenVerifier:
    def fetch():
        return httpx.get(directory.url("authentication") + "/.well-known/jwks.json", timeout=3).json()

    return TokenVerifier(settings.auth_issuer, PLATFORM_AUDIENCE, JwksCache(fetch), SessionRevocations(shared_kv))


class _SubscriptionRegistrar:
    def __init__(self, client: ServiceClient, service: str, event_types: list[str]):
        self.client, self.service, self.event_types = client, service, event_types
        self._stop = threading.Event()
        self.registered = False

    def start(self):
        threading.Thread(target=self._run, name="aalai-subscribe", daemon=True).start()

    def _run(self):
        while not self._stop.is_set() and not self.registered:
            try:
                self.client.put(f"/internal/v1/subscriptions/{self.service}",
                                json={"event_types": self.event_types})
                self.registered = True
                log.info("subscribed to %s", self.event_types)
            except Exception as e:
                log.warning("subscription registration pending: %s", e)
                self._stop.wait(2)

    def stop(self, timeout_s: float = 0):
        self._stop.set()


def create_service(settings: ServiceSettings, *, title: str, routers: Iterable[APIRouter] = (),
                   event_handlers: dict | None = None, subscriptions: Iterable[str] = (),
                   background: Iterable[Callable[[FastAPI], BackgroundLoop]] = (),
                   publisher=None, verifier: TokenVerifier | None = None,
                   authz: AuthzClient | None = None, kv: KV | None = None,
                   version: str = "0.1.0") -> FastAPI:
    name = settings.service_name
    directory = ServiceDirectory.load(settings.services_file)
    signer = ServiceSigner(name, settings.keys_dir)
    registry = ServiceKeyRegistry.load(settings.keys_dir / "service-registry.json")
    service_kv = kv or RedisKV(settings.redis_url, prefix=f"aalai:{name}:")
    shared_kv = kv or RedisKV(settings.redis_url, prefix="aalai:shared:")
    loops: list = []

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        relay = OutboxRelay(app.state.db, app.state.publisher)
        loops.append(BackgroundLoop("outbox", relay.run_once, settings.outbox_interval_s))
        for factory in background:
            loops.append(factory(app))
        if app.state.subscriptions:
            loops.append(_SubscriptionRegistrar(ServiceClient("events", signer, directory), name,
                                                app.state.subscriptions))
        for loop in loops:
            loop.start()
        try:
            yield
        finally:
            for loop in loops:
                loop.stop()
            loops.clear()

    app = FastAPI(title=title, version=version, lifespan=lifespan)
    app.state.settings = settings
    app.state.service_name = name
    app.state.db = Database(settings.effective_database_url)
    app.state.kv = service_kv
    app.state.shared_kv = shared_kv
    app.state.directory = directory
    app.state.signer = signer
    app.state.service_verifier = ServiceVerifier(name, registry)
    app.state.verifier = verifier or _default_verifier(settings, directory, shared_kv)
    app.state.authz = authz or ServiceAuthz(ServiceClient("authorization", signer, directory), service_kv)
    app.state.publisher = publisher or EventsPublisher(ServiceClient("events", signer, directory))
    app.state.subscriptions = list(subscriptions)
    app.state.clients = {}

    def client(target: str) -> ServiceClient:
        if target not in app.state.clients:
            app.state.clients[target] = ServiceClient(target, signer, directory)
        return app.state.clients[target]

    app.state.client = client

    install_error_handlers(app)
    app.add_middleware(RequestAuditMiddleware, service_name=name, get_db=lambda: app.state.db)
    app.add_middleware(RequestContextMiddleware, service_name=name)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        checks = {"database": "up" if app.state.db.ping() else "down",
                  "kv": "up" if app.state.kv.ping() else "down"}
        ok = all(v == "up" for v in checks.values())
        return JSONResponse({"status": "ok" if ok else "degraded", "checks": checks},
                            status_code=200 if ok else 503)

    app.include_router(metrics_router())
    for r in routers:
        app.include_router(r)
    if event_handlers:
        app.include_router(subscriber_router(event_handlers))
    install_access_openapi(app)
    return app


def load_settings(service_name: str, settings_cls: type[ServiceSettings] = ServiceSettings) -> ServiceSettings:
    """Settings from ``AALAI_*`` env vars; the port defaults to the one in the service directory."""
    base = settings_cls(service_name=service_name, port=0)
    port = os.environ.get("AALAI_PORT") or urlparse(ServiceDirectory.load(base.services_file).url(service_name)).port
    return base.model_copy(update={"port": int(port)})


def serve(service_name: str, build_app: Callable[[ServiceSettings], FastAPI],
          settings_cls: type[ServiceSettings] = ServiceSettings) -> None:
    """Entry point for ``python -m aalai_<service>.main``: JSON logs, then uvicorn on the service port."""
    import uvicorn

    settings = load_settings(service_name, settings_cls)
    configure_logging(service_name)
    uvicorn.run(build_app(settings), host=settings.host, port=settings.port, log_config=None)
