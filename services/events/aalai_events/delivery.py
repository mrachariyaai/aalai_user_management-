"""Delivery of stored events to subscribers, with backoff and a dead-letter state."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Callable

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.config import ServiceDirectory
from aalai_common.context import RequestContext
from aalai_common.db import Database
from aalai_common.errors import AalaiError
from aalai_common.events import CloudEvent
from aalai_common.http import ServiceClient
from aalai_common.service_auth import ServiceSigner
from aalai_common.uow import UoW

from . import SERVICE_NAME

log = logging.getLogger("aalai.events.delivery")

MAX_ATTEMPTS = 8
MAX_BACKOFF_S = 600
DEAD_LETTER_ACTION = "events.dead_lettered"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _describe(exc: Exception) -> tuple[str, str]:
    """``(reason code, last_error text)`` for a failed delivery."""
    if isinstance(exc, KeyError):
        return "unknown_subscriber", "unknown_subscriber: not in the service directory"
    if isinstance(exc, AalaiError):
        return exc.code, f"{exc.status} {exc.code}: {exc.message}"[:500]
    return "delivery_failed", f"{type(exc).__name__}: {exc}"[:500]


def _is_dead_letter_notice(event: CloudEvent) -> bool:
    return event.type == "audit.recorded" and event.data.get("action") == DEAD_LETTER_ACTION


class Deliverer:
    """Pushes due ``pending`` deliveries to ``<subscriber>/internal/v1/events``.

    A failed attempt waits ``min(2**attempts, 600)`` seconds before the next. The 8th failure
    marks the delivery ``dead`` and records an ``events.dead_lettered`` audit record through the
    service's own outbox (except for a dead-letter notice itself, which is only logged, so an
    unreachable audit service cannot cause an endless chain of notices).
    """

    def __init__(self, db: Database, signer: ServiceSigner, directory: ServiceDirectory, *,
                 transport: httpx.BaseTransport | None = None,
                 clock: Callable[[], datetime] = _utcnow, timeout_s: float = 3.0):
        self.db, self.signer, self.directory = db, signer, directory
        self.transport, self.clock, self.timeout_s = transport, clock, timeout_s
        self._clients: dict[str, ServiceClient] = {}

    def _client(self, subscriber: str) -> ServiceClient:
        if subscriber not in self._clients:
            self._clients[subscriber] = ServiceClient(subscriber, self.signer, self.directory,
                                                      timeout_s=self.timeout_s, retries=0,
                                                      transport=self.transport)
        return self._clients[subscriber]

    def run_once(self, limit: int = 50) -> int:
        """Attempt up to ``limit`` due deliveries; returns how many were attempted."""
        now = self.clock()
        with self.db.transaction() as conn:
            rows = conn.execute(text(
                "select d.event_id, d.subscriber, d.attempts,"
                "       e.type, e.source, e.subject, e.tenant_id, e.time, e.data"
                " from deliveries d join events e on e.id = d.event_id"
                " where d.status = 'pending' and d.next_attempt_at <= :now"
                " order by e.received_at, d.event_id limit :n for update of d skip locked"),
                {"now": now, "n": limit}).all()
            for row in rows:
                event = CloudEvent(id=row.event_id, type=row.type, source=row.source,
                                   subject=row.subject, tenantid=row.tenant_id, time=row.time,
                                   data=row.data)
                try:
                    self._client(row.subscriber).post("/internal/v1/events",
                                                      json={"event": event.model_dump(mode="json")})
                except Exception as exc:
                    self._failed(conn, row, event, exc, now)
                else:
                    conn.execute(text(
                        "update deliveries set status = 'delivered', delivered_at = :now,"
                        " attempts = attempts + 1, last_error = null"
                        " where event_id = :e and subscriber = :s"),
                        {"now": now, "e": row.event_id, "s": row.subscriber})
        return len(rows)

    def _failed(self, conn: Connection, row, event: CloudEvent, exc: Exception, now: datetime) -> None:
        reason, error = _describe(exc)
        attempts = row.attempts + 1
        key = {"e": row.event_id, "s": row.subscriber, "a": attempts, "err": error}
        if attempts < MAX_ATTEMPTS:
            conn.execute(text(
                "update deliveries set attempts = :a, last_error = :err, next_attempt_at = :next"
                " where event_id = :e and subscriber = :s"),
                {**key, "next": now + timedelta(seconds=min(2 ** attempts, MAX_BACKOFF_S))})
            return
        conn.execute(text("update deliveries set status = 'dead', attempts = :a, last_error = :err"
                          " where event_id = :e and subscriber = :s"), key)
        log.error("event %s (%s) dead-lettered for %s after %d attempts: %s",
                  event.id, event.type, row.subscriber, attempts, error)
        if _is_dead_letter_notice(event):
            return
        UoW(conn, RequestContext.system(SERVICE_NAME), None).audit(
            DEAD_LETTER_ACTION, resource_type="event", resource_id=event.id, result="error",
            reason=reason, tenant_id=event.tenantid,
            details={"event_type": event.type, "subscriber": row.subscriber, "attempts": attempts})
