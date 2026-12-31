"""The audit hash chain: append under a lock, verify end to end.

A record's personal fields are kept out of the append-only chain. They go to the erasable
``audit_personal`` table, and the chain row holds only a salted digest of them.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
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
PERSONAL_FIELDS = ("actor_id", "on_behalf_of", "ip", "user_agent")
_PERSONAL_COLS = ", ".join(PERSONAL_FIELDS)


def canonical_hash(prev_hash: str, record: dict) -> str:
    payload = prev_hash + json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _canonical(record: AuditRecord) -> dict:
    """The hashed form: JSON-mode dump with ``occurred_at`` in UTC, whatever the session timezone."""
    return record.model_copy(update={"occurred_at": _utc(record.occurred_at)}).model_dump(mode="json")


def personal_digest(salt: bytes, values: dict) -> str:
    """HMAC-SHA256, keyed by the row's salt, of the personal fields in ``values``."""
    payload = json.dumps({f: values.get(f) for f in PERSONAL_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hmac.new(salt, payload.encode(), hashlib.sha256).hexdigest()


def _hashed_row(record: AuditRecord, digest: str | None) -> dict:
    """The hashed form of a stored row. Rows older than the side table have no digest."""
    row = _canonical(record)
    if digest is not None:
        row["personal_digest"] = digest
    return row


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
    salt = secrets.token_bytes(32)
    personal = {f: getattr(record, f) for f in PERSONAL_FIELDS}
    digest = personal_digest(salt, personal)
    stored = record.model_copy(update=dict.fromkeys(PERSONAL_FIELDS))
    values = {f: getattr(stored, f) for f in FIELDS}
    values["details"] = json.dumps(details)
    seq = conn.execute(text(
        f"insert into audit_events ({_COLS}, personal_digest, prev_hash, hash)"
        f" values ({_PARAMS}, :personal_digest, :prev_hash, :hash) returning seq"),
        {**values, "personal_digest": digest, "prev_hash": prev,
         "hash": canonical_hash(prev, _hashed_row(stored, digest))}).scalar()
    conn.execute(text(
        f"insert into audit_personal (seq, salt, {_PERSONAL_COLS})"
        " values (:seq, :salt, :actor_id, :on_behalf_of, :ip, :user_agent)"),
        {**personal, "seq": seq, "salt": salt})
    return seq


def erase_personal(conn: Connection, identity_id: str) -> int:
    """Delete the personal fields of every record ``identity_id`` acted in; returns the row count."""
    # The append lock, so an append still in flight cannot slip past the delete.
    conn.execute(text("select pg_advisory_xact_lock(:k)"), {"k": LOCK_KEY})
    return conn.execute(text("delete from audit_personal where actor_id = :id or on_behalf_of = :id"),
                        {"id": identity_id}).rowcount


def verify_chain(conn: Connection, start_seq: int = 1, batch: int = 1000) -> tuple[bool, int, int | None]:
    """Re-hash every row from ``start_seq``: ``(ok, rows checked, first bad seq or None)``."""
    prev = conn.execute(text("select hash from audit_events where seq < :s order by seq desc limit 1"),
                        {"s": start_seq}).scalar() or GENESIS
    checked, after = 0, start_seq - 1
    while True:
        rows = conn.execute(text(
            f"select seq, prev_hash, hash, personal_digest, {_COLS} from audit_events"
            " where seq > :a order by seq limit :n"),
            {"a": after, "n": batch}).mappings().all()
        if not rows:
            return True, checked, None
        for row in rows:
            checked += 1
            try:
                record = AuditRecord.model_validate({f: row[f] for f in FIELDS})
                expected = canonical_hash(prev, _hashed_row(record, row["personal_digest"]))
            except ValidationError:
                return False, checked, row["seq"]
            if row["prev_hash"] != prev or row["hash"] != expected:
                return False, checked, row["seq"]
            prev, after = row["hash"], row["seq"]


def verify_personal(conn: Connection, batch: int = 1000) -> tuple[bool, int, int | None]:
    """Check every side row against its chain digest: ``(ok, rows checked, first bad seq or None)``."""
    checked, after = 0, 0
    while True:
        rows = conn.execute(text(
            f"select p.seq, p.salt, {', '.join('p.' + f for f in PERSONAL_FIELDS)}, e.personal_digest"
            " from audit_personal p join audit_events e on e.seq = p.seq"
            " where p.seq > :a order by p.seq limit :n"), {"a": after, "n": batch}).mappings().all()
        if not rows:
            return True, checked, None
        for row in rows:
            checked += 1
            if personal_digest(bytes(row["salt"]), row) != row["personal_digest"]:
                return False, checked, row["seq"]
            after = row["seq"]
