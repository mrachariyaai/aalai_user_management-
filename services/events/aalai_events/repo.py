"""Storage for events, subscriptions and deliveries."""
from __future__ import annotations

import json

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.events import CloudEvent, type_matches


def store_events(conn: Connection, events: list[CloudEvent]) -> tuple[int, int]:
    """Insert events once each and queue a delivery per matching subscriber.

    Returns ``(accepted, duplicates)``. A duplicate (same event id) is ignored entirely, so a
    publisher retrying after a lost response never causes a second delivery.
    """
    subs = conn.execute(text("select subscriber, event_types from subscriptions")).all()
    accepted = 0
    for event in events:
        fresh = conn.execute(text(
            "insert into events (id, type, source, subject, tenant_id, time, data)"
            " values (:id, :type, :source, :subject, :tenant_id, :time, cast(:data as jsonb))"
            " on conflict (id) do nothing returning seq"),
            {"id": event.id, "type": event.type, "source": event.source, "subject": event.subject,
             "tenant_id": event.tenantid, "time": event.time,
             "data": json.dumps(event.data, default=str)}).first()
        if not fresh:
            continue
        accepted += 1
        for sub in subs:
            if any(type_matches(p, event.type) for p in sub.event_types):
                conn.execute(text("insert into deliveries (event_id, subscriber, seq) values (:e, :s, :q)"),
                             {"e": event.id, "s": sub.subscriber, "q": fresh.seq})
    return accepted, len(events) - accepted


def upsert_subscription(conn: Connection, subscriber: str, event_types: list[str]) -> None:
    conn.execute(text(
        "insert into subscriptions (subscriber, event_types) values (:s, :t)"
        " on conflict (subscriber) do update set event_types = excluded.event_types, updated_at = now()"),
        {"s": subscriber, "t": event_types})
