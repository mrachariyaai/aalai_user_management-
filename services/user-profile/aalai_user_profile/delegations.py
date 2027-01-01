"""Family delegates (design §6): an adult chooses someone to act for them. The adult makes an invite, and the person
they give its one-time code to accepts it, signed in as themselves. The link is a ``family_delegate`` row of
``dependents``: the delegate holds it, and the adult is its dependent. It records no scopes (P22): what a delegate may
do is for authorization to decide.

A code is 32 random bytes. It is shown once, and kept only as its SHA-256. Nobody can guess one, so an unknown, used,
cancelled or expired code gets one answer, 404 ``invite_not_found``. An invite is open while it is not accepted, not
cancelled and not expired, by the app's clock, and only an open invite can be accepted or cancelled.

Locks are taken in one order: an invite, then the adult's ``users`` row. Whatever a limit or an existing link decides
is checked under the adult's lock, and a refusal raises before anything is written. The link insert then checks its
foreign keys, which takes a key-share lock on the delegate's ``users`` row too. Another accept, of an invite the
delegate made, may hold that row: two people accepting each other's invites at once, or a ring of them. The adult's
row is held ``for no key update`` (``lock_holder``), which never blocks a key-share lock, so such accepts never wait on
each other.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import Conflict, NotFound
from aalai_common.ids import new_id

from .dependents import lock_holder

MAX_CODE_LENGTH = 100  # a code is 43 characters: a much longer one is no code, and is not even hashed
_OPEN = "accepted_at is null and cancelled_at is null and expires_at > :now"
_ACTIVE_DELEGATION = "type = 'family_delegate' and status = 'active'"
_LINK = "select id, type, holder_id, dependent_id, status, created_at from dependents"


def code_hash(code: str) -> str:
    """How a code is stored and found. Codes are ASCII: the caller refuses anything else first."""
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def invite_not_found() -> NotFound:
    return NotFound("invite_not_found", "No open invite has this code")


def delegate_limit(limit: int) -> Conflict:
    return Conflict("delegate_limit", f"A person may have at most {limit} family delegates")


def create_invite(conn: Connection, dependent_id: str, *, now: datetime, ttl_s: int) -> tuple[str, str, datetime]:
    """A new invite from the adult ``dependent_id``, whose account exists: its ID, its code and when it expires. This
    is the only time the code is seen."""
    invite_id, code = new_id("dli"), secrets.token_urlsafe(32)
    expires_at = conn.execute(text(
        "insert into delegation_invites (id, dependent_id, code_hash, created_at, expires_at)"
        " values (:id, :adult, :hash, :now, :expires_at) returning expires_at"),
        {"id": invite_id, "adult": dependent_id, "hash": code_hash(code), "now": now,
         "expires_at": now + timedelta(seconds=ttl_s)}).scalar_one()
    return invite_id, code, expires_at


def count_open_invites(conn: Connection, dependent_id: str, *, now: datetime) -> int:
    return conn.execute(text(f"select count(*) from delegation_invites where dependent_id = :adult and {_OPEN}"),
                        {"adult": dependent_id, "now": now}).scalar_one()


def count_delegates(conn: Connection, dependent_id: str) -> int:
    return conn.execute(text(f"select count(*) from dependents where dependent_id = :adult and {_ACTIVE_DELEGATION}"),
                        {"adult": dependent_id}).scalar_one()


def accept_invite(conn: Connection, code: str, delegate_id: str, *, now: datetime,
                  max_delegates: int) -> tuple[str, str]:
    """Make ``delegate_id``, whose account exists, the family delegate of the adult whose invite has this code: the new
    link's ID and the adult's AALAI ID. A refusal raises before anything is written, so a refused accept leaves the
    invite open for the person it was meant for. Whitespace around the code is not part of it: a pasted code often
    brings a space or a line break."""
    code = code.strip()
    if len(code) > MAX_CODE_LENGTH or not code.isascii():
        raise invite_not_found()
    invite = conn.execute(text(
        "select id, dependent_id, expires_at, accepted_at, cancelled_at from delegation_invites"
        " where code_hash = :hash for update"), {"hash": code_hash(code)}).mappings().first()
    if (invite is None or invite["accepted_at"] is not None or invite["cancelled_at"] is not None
            or invite["expires_at"] <= now):
        raise invite_not_found()
    grantor_id = invite["dependent_id"]
    if grantor_id == delegate_id:
        raise Conflict("cannot_delegate_to_self", "An invite is for someone else: its maker cannot accept it")
    # Taken before the existing link is looked for, too: two of the adult's invites accepted at once by one person would
    # otherwise both find none, and the second insert would lose to the one-active-link index.
    lock_holder(conn, grantor_id)
    if conn.execute(text(f"select 1 from dependents where holder_id = :delegate and dependent_id = :adult"
                         f" and {_ACTIVE_DELEGATION}"), {"delegate": delegate_id, "adult": grantor_id}).first():
        raise Conflict("already_delegated", "You are already this person's family delegate")
    if count_delegates(conn, grantor_id) >= max_delegates:
        raise delegate_limit(max_delegates)
    link_id = new_id("dep")
    conn.execute(text(
        "insert into dependents (id, type, holder_id, dependent_id, created_at)"
        " values (:id, 'family_delegate', :delegate, :adult, :now)"),
        {"id": link_id, "delegate": delegate_id, "adult": grantor_id, "now": now})
    conn.execute(text("update delegation_invites set accepted_at = :now, accepted_link_id = :link where id = :id"),
                 {"id": invite["id"], "link": link_id, "now": now})
    return link_id, grantor_id


def cancel_invite(conn: Connection, invite_id: str, caller_id: str, *, now: datetime) -> bool:
    """Cancel an open invite the caller made. False for any other: someone else's is as unknown as a missing one."""
    return conn.execute(text(
        f"update delegation_invites set cancelled_at = :now where id = :id and dependent_id = :caller and {_OPEN}"),
        {"id": invite_id, "caller": caller_id, "now": now}).rowcount == 1


def end_delegation(conn: Connection, link_id: str, caller_id: str, *, now: datetime) -> tuple[dict, str] | None:
    """End an active family-delegate link the caller is on: ``revoked`` when the adult ends it, ``resigned`` when the
    delegate does. The link and the reason, or None for any other link, a guardian link included. The link is locked
    before it is checked, so two ends, or an end and anything else that changes the link, cannot both act."""
    link = conn.execute(text(f"{_LINK} where id = :id and :caller in (holder_id, dependent_id) for update"),
                        {"id": link_id, "caller": caller_id}).mappings().first()
    if link is None or link["type"] != "family_delegate" or link["status"] != "active":
        return None
    reason = "revoked" if caller_id == link["dependent_id"] else "resigned"
    conn.execute(text("update dependents set status = 'ended', ended_at = :now, end_reason = :reason where id = :id"),
                 {"id": link_id, "now": now, "reason": reason})
    return dict(link), reason


def delegation_link(conn: Connection, link_id: str) -> dict:
    """A family-delegate link that exists."""
    return dict(conn.execute(text(f"{_LINK} where id = :id"), {"id": link_id}).mappings().one())


def delegates_of(conn: Connection, dependent_id: str) -> list[dict]:
    """The active links of the delegates the adult ``dependent_id`` has chosen, oldest first."""
    rows = conn.execute(text(f"{_LINK} where dependent_id = :adult and {_ACTIVE_DELEGATION} order by created_at, id"),
                        {"adult": dependent_id}).mappings()
    return [dict(row) for row in rows]


def delegations_held(conn: Connection, holder_id: str) -> list[dict]:
    """The active links that make ``holder_id`` someone's family delegate, oldest first."""
    rows = conn.execute(text(f"{_LINK} where holder_id = :holder and {_ACTIVE_DELEGATION} order by created_at, id"),
                        {"holder": holder_id}).mappings()
    return [dict(row) for row in rows]


def open_invites(conn: Connection, dependent_id: str, *, now: datetime) -> list[dict]:
    """The adult's open invites, oldest first. A code is never kept, so none can be listed."""
    rows = conn.execute(text(f"select id, created_at, expires_at from delegation_invites"
                             f" where dependent_id = :adult and {_OPEN} order by created_at, id"),
                        {"adult": dependent_id, "now": now}).mappings()
    return [dict(row) for row in rows]
