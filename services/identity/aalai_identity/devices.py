"""Devices a person signs in from, each known by a token only the device holds.

Only the token's SHA-256 is stored; the token itself never reaches logs, events or audit records.
"""
from __future__ import annotations

import hashlib
import secrets

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.ids import new_id

TOKEN_BYTES = 32


def _hash(token: str) -> str:
    # surrogatepass: a malformed token is merely an unknown one, not an error
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def touch_device(conn: Connection, identity_id: str, token: str) -> str | None:
    """Record that the identity's active device holding ``token`` was seen; its id, if there is one."""
    return conn.execute(text(
        "update devices set last_seen_at = now()"
        " where token_hash = :hash and identity_id = :identity_id and revoked_at is null returning id"),
        {"hash": _hash(token), "identity_id": identity_id}).scalar()


def add_device(conn: Connection, identity_id: str, name: str | None, platform: str | None,
               user_agent: str | None) -> tuple[str, str]:
    """Register a new device; returns ``(id, token)``."""
    device_id, token = new_id("dev"), secrets.token_urlsafe(TOKEN_BYTES)
    conn.execute(text(
        "insert into devices (id, identity_id, name, platform, user_agent, token_hash)"
        " values (:id, :identity_id, :name, :platform, :user_agent, :hash)"),
        {"id": device_id, "identity_id": identity_id, "name": name, "platform": platform,
         "user_agent": user_agent, "hash": _hash(token)})
    return device_id, token


def active_devices(conn: Connection, identity_id: str) -> list[dict]:
    rows = conn.execute(text(
        "select id, name, platform, created_at, last_seen_at from devices"
        " where identity_id = :identity_id and revoked_at is null order by created_at, id"),
        {"identity_id": identity_id}).mappings().all()
    return [dict(r) for r in rows]


def revoke_device(conn: Connection, identity_id: str, device_id: str) -> bool:
    """``False`` if the identity has no such active device."""
    return conn.execute(text(
        "update devices set revoked_at = now()"
        " where id = :id and identity_id = :identity_id and revoked_at is null"),
        {"id": device_id, "identity_id": identity_id}).rowcount == 1
