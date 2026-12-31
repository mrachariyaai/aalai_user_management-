"""Links between people, in the ``dependents`` table: here, a guardian and the minor they added.

Callers hold the guardian's ``users`` row (``lock_holder``) before they count or add links, so neither a limit nor
an Idempotency-Key can be raced past. The row is held ``for no key update``. That excludes every other ``lock_holder``
and every change to the row, but not the key-share lock that a foreign-key check takes. A link insert checks both
people's rows that way, so it never waits for anyone's ``lock_holder``.
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.ids import new_id

from .guardians import GuardianVerification

_SELECT = ("select id, type, holder_id, dependent_id, status, verification_method, verified_at, created_at"
           " from dependents")


def lock_holder(conn: Connection, holder_id: str) -> None:
    """Hold the person's ``users`` row until commit. It must exist: a lock on a missing row locks nothing.

    ``for no key update`` conflicts with itself and with ``update_account``'s ``for update``, so whatever it guards is
    checked by one request at a time. It does not conflict with a foreign-key check's key-share lock. With ``for
    update``, two people accepting each other's invites at once would each hold the row that the other's link insert
    checks, and wait on each other."""
    conn.execute(text("select 1 from users where id = :id for no key update"), {"id": holder_id}).one()


def count_guardian_links(conn: Connection, holder_id: str) -> int:
    return conn.execute(text(
        "select count(*) from dependents where holder_id = :holder and type = 'guardian' and status = 'active'"),
        {"holder": holder_id}).scalar_one()


def add_guardian_link(conn: Connection, *, holder_id: str, dependent_id: str, verification: GuardianVerification,
                      idempotency_key_hash: str | None) -> str:
    """The new link's ID. Both people's accounts exist."""
    link_id = new_id("dep")
    conn.execute(text(
        "insert into dependents (id, type, holder_id, dependent_id, verification_method, verified_at,"
        " idempotency_key_hash) values (:id, 'guardian', :holder, :dependent, :method, :verified_at, :key)"),
        {"id": link_id, "holder": holder_id, "dependent": dependent_id, "method": verification.method,
         "verified_at": verification.verified_at, "key": idempotency_key_hash})
    return link_id


def guardian_links(conn: Connection, holder_id: str) -> list[dict]:
    """The active guardian links ``holder_id`` holds, oldest first."""
    rows = conn.execute(text(
        f"{_SELECT} where holder_id = :holder and type = 'guardian' and status = 'active' order by created_at, id"),
        {"holder": holder_id}).mappings()
    return [dict(row) for row in rows]


def guardian_link(conn: Connection, holder_id: str, link_id: str) -> dict | None:
    """The link, if it is an active guardian link that ``holder_id`` holds."""
    row = conn.execute(text(
        f"{_SELECT} where id = :id and holder_id = :holder and type = 'guardian' and status = 'active'"),
        {"id": link_id, "holder": holder_id}).mappings().first()
    return dict(row) if row else None


def link_for_key(conn: Connection, holder_id: str, key_hash: str) -> dict | None:
    """The link ``holder_id`` made with this Idempotency-Key, if any."""
    row = conn.execute(text(f"{_SELECT} where holder_id = :holder and idempotency_key_hash = :key"),
                       {"holder": holder_id, "key": key_hash}).mappings().first()
    return dict(row) if row else None
