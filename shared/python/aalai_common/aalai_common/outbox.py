"""Transactional outbox and its relay."""
from __future__ import annotations

import json
import logging
import threading
from typing import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection

from .db import Database
from .events import CloudEvent

log = logging.getLogger("aalai.outbox")


def write_event(conn: Connection, event: CloudEvent) -> None:
    conn.execute(text(
        "insert into event_outbox (id, type, source, subject, tenant_id, time, data)"
        " values (:id, :type, :source, :subject, :tenant_id, :time, cast(:data as jsonb))"),
        {"id": event.id, "type": event.type, "source": event.source, "subject": event.subject,
         "tenant_id": event.tenantid, "time": event.time, "data": json.dumps(event.data, default=str)})


class OutboxRelay:
    """Publishes unpublished outbox rows in order. Rows stay until publish succeeds."""

    def __init__(self, db: Database, publish: Callable[[list[CloudEvent]], None], batch: int = 100):
        self.db = db
        self.publish = publish
        self.batch = batch

    def run_once(self) -> int:
        with self.db.transaction() as conn:
            rows = conn.execute(text(
                "select seq, id, type, source, subject, tenant_id, time, data from event_outbox"
                " where published_at is null order by seq limit :n for update skip locked"),
                {"n": self.batch}).all()
            if not rows:
                return 0
            seqs = [r.seq for r in rows]
            events = [CloudEvent(id=r.id, type=r.type, source=r.source, subject=r.subject,
                                 tenantid=r.tenant_id, time=r.time, data=r.data) for r in rows]
            try:
                self.publish(events)
            except Exception as e:  # keep rows; record the attempt
                conn.execute(text("update event_outbox set attempts = attempts + 1, last_error = :err"
                                  " where seq = any(:seqs)"), {"err": f"{type(e).__name__}: {e}"[:500], "seqs": seqs})
                log.warning("outbox publish failed; %d event(s) kept", len(seqs))
                return 0
            conn.execute(text("update event_outbox set published_at = now() where seq = any(:seqs)"),
                         {"seqs": seqs})
            return len(seqs)


class BackgroundLoop:
    """Runs ``fn`` every ``interval_s`` in a daemon thread; exceptions are logged, not fatal."""

    def __init__(self, name: str, fn: Callable[[], object], interval_s: float):
        self.name = name
        self.fn = fn
        self.interval_s = interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name=f"aalai-{self.name}", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.fn()
            except Exception:
                log.exception("background loop %s failed", self.name)
            self._stop.wait(self.interval_s)

    def stop(self, timeout_s: float = 5) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout_s)
