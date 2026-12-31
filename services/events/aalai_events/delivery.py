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


def _is_permanent(exc: Exception) -> bool:
    """The subscriber refused this event (a 4xx), or is not a known service.

    Outages - connection errors, timeouts, 5xx, 408 and 429 - are not permanent: they only
    delay delivery (spec §5.7, no write is silent even while audit is down).
    """
    if isinstance(exc, KeyError):
        return True
    return isinstance(exc, AalaiError) and 400 <= exc.status < 500 and exc.status not in (408, 429)


def _is_dead_letter_notice(event: CloudEvent) -> bool:
    return event.type == "audit.recorded" and event.data.get("action") == DEAD_LETTER_ACTION


class Deliverer:
    """Pushes due deliveries to ``<subscriber>/internal/v1/events``, per subscriber in order.

    - Order: each subscriber receives events in arrival order (``seq``). Only a subscriber's
      oldest pending delivery is due, so an event waiting to be retried is never overtaken.
    - Each delivery is its own short transaction (one HTTP post), and a failure stops only
      that subscriber for this run, so a hung subscriber costs one timeout per run.
    - A failed attempt waits ``min(2**attempts, 600)`` seconds. An outage only delays. A
      refusal (4xx) dead-letters on the 8th attempt and records an ``events.dead_lettered``
      audit record through the service's own outbox (except for a dead-letter notice itself,
      which is only logged).
    - An advisory lock per subscriber keeps two deliverers from interleaving one subscriber.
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
        """Deliver up to ``limit`` due events per subscriber; returns how many were attempted."""
        now = self.clock()
        with self.db.transaction() as conn:
            subscribers = [r.subscriber for r in conn.execute(text(
                "select subscriber from (select distinct on (subscriber) subscriber, next_attempt_at"
                "   from deliveries where status = 'pending' order by subscriber, seq) heads"
                " where next_attempt_at <= :now order by subscriber"), {"now": now})]
        attempted = 0
        for subscriber in subscribers:
            for _ in range(limit):
                outcome = self._deliver_head(subscriber, now)
                if outcome is None:
                    break
                attempted += 1
                if not outcome:
                    break  # later events for this subscriber wait behind the failed one
        return attempted

    def _deliver_head(self, subscriber: str, now: datetime) -> bool | None:
        """Attempt the subscriber's oldest pending delivery. None: nothing due (or busy)."""
        with self.db.transaction() as conn:
            if not conn.execute(text("select pg_try_advisory_xact_lock(hashtext('aalai.deliver.' || :s))"),
                                {"s": subscriber}).scalar():
                return None
            row = conn.execute(text(
                "select d.event_id, d.subscriber, d.attempts, d.next_attempt_at,"
                "       e.type, e.source, e.subject, e.tenant_id, e.time, e.data"
                " from deliveries d join events e on e.id = d.event_id"
                " where d.subscriber = :s and d.status = 'pending'"
                " order by d.seq limit 1 for update of d"), {"s": subscriber}).first()
            if row is None or row.next_attempt_at > now:
                return None
            event = CloudEvent(id=row.event_id, type=row.type, source=row.source,
                               subject=row.subject, tenantid=row.tenant_id, time=row.time,
                               data=row.data)
            try:
                self._client(subscriber).post("/internal/v1/events",
                                              json={"event": event.model_dump(mode="json")})
            except Exception as exc:
                self._failed(conn, row, event, exc, now)
                return False
            conn.execute(text(
                "update deliveries set status = 'delivered', delivered_at = :now,"
                " attempts = attempts + 1, last_error = null"
                " where event_id = :e and subscriber = :s"),
                {"now": now, "e": row.event_id, "s": subscriber})
            return True

    def _failed(self, conn: Connection, row, event: CloudEvent, exc: Exception, now: datetime) -> None:
        reason, error = _describe(exc)
        attempts = row.attempts + 1
        key = {"e": row.event_id, "s": row.subscriber, "a": attempts, "err": error}
        if attempts < MAX_ATTEMPTS or not _is_permanent(exc):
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
