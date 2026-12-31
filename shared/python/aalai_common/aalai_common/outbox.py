"""Transactional outbox and its relay."""
from __future__ import annotations

import json
import logging
import threading
from typing import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection

from .db import Database
from .errors import AalaiError
from .events import CloudEvent

log = logging.getLogger("aalai.outbox")


def write_event(conn: Connection, event: CloudEvent) -> None:
    conn.execute(text(
        "insert into event_outbox (id, type, source, subject, tenant_id, time, data)"
        " values (:id, :type, :source, :subject, :tenant_id, :time, cast(:data as jsonb))"),
        {"id": event.id, "type": event.type, "source": event.source, "subject": event.subject,
         "tenant_id": event.tenantid, "time": event.time, "data": json.dumps(event.data, default=str)})


# Statuses meaning "the broker refuses this content" (malformed, too large). Anything else,
# including 401/403 (a key or registry problem that affects every event), keeps the rows.
REJECTED_STATUSES = {400, 413, 422}


def _rejected(exc: Exception) -> bool:
    return isinstance(exc, AalaiError) and exc.status in REJECTED_STATUSES


class OutboxRelay:
    """Publishes unpublished outbox rows in order. Rows stay until publish succeeds.

    When the broker rejects a batch's content, the batch is retried one event at a time; an
    event rejected on its own is parked (``rejected_at``, logged as an error) so it cannot block
    the rest of the outbox.
    """

    def __init__(self, db: Database, publish: Callable[[list[CloudEvent]], None], batch: int = 100):
        self.db = db
        self.publish = publish
        self.batch = batch

    def run_once(self) -> int:
        with self.db.transaction() as conn:
            rows = conn.execute(text(
                "select seq, id, type, source, subject, tenant_id, time, data from event_outbox"
                " where published_at is null and rejected_at is null"
                " order by seq limit :n for update skip locked"),
                {"n": self.batch}).all()
            if not rows:
                return 0
            events = [CloudEvent(id=r.id, type=r.type, source=r.source, subject=r.subject,
                                 tenantid=r.tenant_id, time=r.time, data=r.data) for r in rows]
            try:
                self.publish(events)
            except Exception as e:
                if _rejected(e) and len(rows) > 1:
                    return self._one_by_one(conn, rows, events)
                self._failed(conn, [r.seq for r in rows], e)
                return 0
            self._published(conn, [r.seq for r in rows])
            return len(rows)

    def _one_by_one(self, conn: Connection, rows, events: list[CloudEvent]) -> int:
        published = 0
        for i, (row, event) in enumerate(zip(rows, events)):
            try:
                self.publish([event])
            except Exception as e:
                if not _rejected(e):  # transient: keep this and every later row, in order
                    self._failed(conn, [r.seq for r in rows[i:]], e)
                    return published
                self._failed(conn, [row.seq], e, reject=True)
                continue
            self._published(conn, [row.seq])
            published += 1
        return published

    @staticmethod
    def _published(conn: Connection, seqs: list[int]) -> None:
        conn.execute(text("update event_outbox set published_at = now() where seq = any(:seqs)"),
                     {"seqs": seqs})

    @staticmethod
    def _failed(conn: Connection, seqs: list[int], exc: Exception, *, reject: bool = False) -> None:
        conn.execute(text(
            "update event_outbox set attempts = attempts + 1, last_error = :err,"
            " rejected_at = case when :reject then now() else rejected_at end"
            " where seq = any(:seqs)"),
            {"err": f"{type(exc).__name__}: {exc}"[:500], "seqs": seqs, "reject": reject})
        if reject:
            log.error("outbox event rejected by the broker and parked: seq=%s (%s)", seqs[0], exc)
        else:
            log.warning("outbox publish failed; %d event(s) kept", len(seqs))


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
