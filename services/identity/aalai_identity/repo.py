"""Storage for identities, their pseudonym secrets and their links to other systems."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from sqlalchemy import text
from sqlalchemy.engine import Connection, RowMapping

from aalai_common.ids import new_ulid

from .did import identity_did

ID_PREFIXES = {"user": "usr", "business": "biz", "agent": "agt", "application": "app"}
SECRET_BYTES = 32
_SELECT = "select id, kind, did, status, encryption_jwk, created_at from identities"


def create_identity(conn: Connection, kind: str, id_domain: str, did: str | None = None) -> tuple[str, str]:
    """Insert an identity and its pseudonym secret; returns ``(id, did)``.

    ``did`` defaults to the platform's did:web form; callers with their own key pass a did:key.
    """
    ulid = new_ulid()
    identity_id = f"{ID_PREFIXES[kind]}_{ulid}"
    did = did or identity_did(id_domain, ulid)
    conn.execute(text("insert into identities (id, kind, did) values (:id, :kind, :did)"),
                 {"id": identity_id, "kind": kind, "did": did})
    conn.execute(text("insert into pseudonym_secrets (identity_id, secret) values (:id, :secret)"),
                 {"id": identity_id, "secret": secrets.token_bytes(SECRET_BYTES)})
    return identity_id, did


def get_identity(conn: Connection, identity_id: str) -> RowMapping | None:
    return conn.execute(text(f"{_SELECT} where id = :id"), {"id": identity_id}).mappings().first()


def get_identity_by_did(conn: Connection, did: str) -> RowMapping | None:
    return conn.execute(text(f"{_SELECT} where did = :did"), {"did": did}).mappings().first()


def set_encryption_key(conn: Connection, identity_id: str, jwk: dict) -> bool:
    """``False`` if there is no such identity."""
    return conn.execute(text(
        "update identities set encryption_jwk = cast(:jwk as jsonb), updated_at = now() where id = :id"),
        {"id": identity_id, "jwk": json.dumps(jwk)}).rowcount == 1


def pseudonyms(conn: Connection, identity_ids: list[str]) -> dict[str, str | None]:
    """HMAC-SHA256(the identity's secret, its id) in hex, per id; ``None`` for an unknown id."""
    rows = conn.execute(text(
        "select identity_id, secret from pseudonym_secrets where identity_id = any(:ids)"),
        {"ids": identity_ids}).all()
    found = {r.identity_id: hmac.new(bytes(r.secret), r.identity_id.encode(), hashlib.sha256).hexdigest()
             for r in rows}
    return {i: found.get(i) for i in identity_ids}


def pseudonym(conn: Connection, identity_id: str) -> str | None:
    return pseudonyms(conn, [identity_id])[identity_id]


def add_external_link(conn: Connection, system: str, external_id: str, identity_id: str) -> bool:
    """``False`` if ``(system, external_id)`` is already linked, also when linked concurrently."""
    return conn.execute(text(
        "insert into external_identity_links (system, external_id, identity_id)"
        " values (:system, :external_id, :identity_id) on conflict (system, external_id) do nothing"),
        {"system": system, "external_id": external_id, "identity_id": identity_id}).rowcount == 1


def linked_identity(conn: Connection, system: str, external_id: str) -> str | None:
    return conn.execute(text(
        "select identity_id from external_identity_links"
        " where system = :system and external_id = :external_id"),
        {"system": system, "external_id": external_id}).scalar()
