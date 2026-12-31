"""Audit service app. Run with ``python -m aalai_audit.main``."""
from __future__ import annotations

import logging

from fastapi import FastAPI
from pydantic import ValidationError

from aalai_common.app import create_service, serve
from aalai_common.audit import AuditRecord
from aalai_common.config import ServiceSettings
from aalai_common.db import Database
from aalai_common.errors import ValidationFailed
from aalai_common.events import CloudEvent
from aalai_common.kv import KV
from aalai_common.tokens import TokenVerifier
from aalai_common.uow import UoW

from . import SERVICE_NAME, __version__
from .api import router
from .chain import append

log = logging.getLogger("aalai.audit")


def on_audit_recorded(uow: UoW, event: CloudEvent) -> None:
    """Append a delivered record. A service may only record audit entries in its own name."""
    try:
        record = AuditRecord.model_validate(event.data)
    except ValidationError as e:
        raise ValidationFailed("invalid_audit_record", "Event data is not a valid audit record",
                               details={"errors": e.error_count()}) from e
    if record.source_service != event.source:
        raise ValidationFailed("source_mismatch", "Audit record source does not match the event source",
                               details={"event_source": event.source, "record_source": record.source_service})
    append(uow.conn, record)


class LocalAppendPublisher:
    """Outbox publisher for the audit service: its own audit records go straight into the chain."""

    def __init__(self) -> None:
        self.db: Database | None = None

    def __call__(self, events: list[CloudEvent]) -> None:
        with self.db.transaction() as conn:
            for event in events:
                if event.type == "audit.recorded":
                    append(conn, AuditRecord.model_validate(event.data))
                else:
                    log.warning("audit service does not publish %s events; dropped %s", event.type, event.id)


def build_app(settings: ServiceSettings, *, kv: KV | None = None,
              verifier: TokenVerifier | None = None) -> FastAPI:
    publisher = LocalAppendPublisher()
    app = create_service(settings, title="AALAI Audit", routers=[router],
                         event_handlers={"audit.recorded": on_audit_recorded},
                         subscriptions=["audit.recorded"], publisher=publisher,
                         verifier=verifier, kv=kv, version=__version__)
    publisher.db = app.state.db
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app)


if __name__ == "__main__":
    main()
