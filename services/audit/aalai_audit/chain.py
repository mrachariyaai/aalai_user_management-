"""The audit hash chain: append under a lock, verify end to end."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.audit import AuditRecord

GENESIS = "0" * 64
LOCK_KEY = 7212001
FIELDS = list(AuditRecord.model_fields)
_COLS = ", ".join(FIELDS)
_PARAMS = ", ".join(f"cast(:{f} as jsonb)" if f == "details" else f":{f}" for f in FIELDS)


def canonical_hash(prev_hash: str, record: dict) -> str:
    payload = prev_hash + json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _canonical(record: AuditRecord) -> dict:
    """The hashed form: JSON-mode dump with ``occurred_at`` in UTC, whatever the session timezone."""
    return record.model_copy(update={"occurred_at": _utc(record.occurred_at)}).model_dump(mode="json")


def append(conn: Connection, record: AuditRecord) -> int | None:
    """Append ``record`` to the chain; ``None`` if its id is already recorded."""
    conn.execute(text("select pg_advisory_xact_lock(:k)"), {"k": LOCK_KEY})
    if conn.execute(text("select 1 from audit_events where id = :id"), {"id": record.id}).first():
        return None
    # Hash what a later read returns: jsonb normalises numbers (1e20 reads back as an integer).
    details = conn.execute(text("select cast(:d as jsonb)"),
                           {"d": json.dumps(record.details, default=str)}).scalar()
    record = record.model_copy(update={"occurred_at": _utc(record.occurred_at), "details": details})
    prev = conn.execute(text("select hash from audit_events order by seq desc limit 1")).scalar() or GENESIS
    values = {f: getattr(record, f) for f in FIELDS}
    values["details"] = json.dumps(details)
    return conn.execute(text(
        f"insert into audit_events ({_COLS}, prev_hash, hash) values ({_PARAMS}, :prev_hash, :hash)"
        " returning seq"),
        {**values, "prev_hash": prev, "hash": canonical_hash(prev, _canonical(record))}).scalar()


def verify_chain(conn: Connection, start_seq: int = 1, batch: int = 1000) -> tuple[bool, int, int | None]:
    """Re-hash every row from ``start_seq``: ``(ok, rows checked, first bad seq or None)``."""
    prev = conn.execute(text("select hash from audit_events where seq < :s order by seq desc limit 1"),
                        {"s": start_seq}).scalar() or GENESIS
    checked, after = 0, start_seq - 1
    while True:
        rows = conn.execute(text(
            f"select seq, prev_hash, hash, {_COLS} from audit_events where seq > :a order by seq limit :n"),
            {"a": after, "n": batch}).mappings().all()
        if not rows:
            return True, checked, None
        for row in rows:
            checked += 1
            try:
                expected = canonical_hash(prev, _canonical(AuditRecord.model_validate({f: row[f] for f in FIELDS})))
            except ValidationError:
                return False, checked, row["seq"]
            if row["prev_hash"] != prev or row["hash"] != expected:
                return False, checked, row["seq"]
            prev, after = row["hash"], row["seq"]
