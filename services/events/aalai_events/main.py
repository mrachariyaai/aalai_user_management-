"""Events service app. Run with ``python -m aalai_events.main``."""
from __future__ import annotations

from fastapi import FastAPI

from aalai_common.app import create_service, serve
from aalai_common.config import ServiceSettings
from aalai_common.db import Database
from aalai_common.events import CloudEvent
from aalai_common.kv import KV
from aalai_common.outbox import BackgroundLoop

from . import SERVICE_NAME, __version__
from .delivery import Deliverer
from .internal_api import router
from .repo import store_events

DELIVERY_INTERVAL_S = 0.5


class LocalPublisher:
    """Outbox publisher for the broker itself: its own events are stored directly, with no HTTP."""

    def __init__(self) -> None:
        self.db: Database | None = None

    def __call__(self, events: list[CloudEvent]) -> None:
        with self.db.transaction() as conn:
            store_events(conn, events)


def _delivery_loop(app: FastAPI) -> BackgroundLoop:
    deliverer = Deliverer(app.state.db, app.state.signer, app.state.directory)
    return BackgroundLoop("deliver", deliverer.run_once, DELIVERY_INTERVAL_S)


def build_app(settings: ServiceSettings, *, kv: KV | None = None) -> FastAPI:
    publisher = LocalPublisher()
    app = create_service(settings, title="AALAI Events", routers=[router], publisher=publisher,
                         background=[_delivery_loop], kv=kv, version=__version__)
    publisher.db = app.state.db
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app)


if __name__ == "__main__":
    main()
