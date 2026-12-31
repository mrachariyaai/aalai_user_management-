"""Which data-vault sections a person has filled, and at what version. The content stays in data-vault."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import Conflict

VAULT_SECTIONS = ("basic", "lifestyle", "shopping", "location", "family")


def record_section(conn: Connection, identity_id: str, section: str, version: int) -> dict:
    """Keep the highest version reported for a section; ``changed`` is False for the one already stored.
    An older one is 409 ``stale_version``. The caller has ensured the account exists."""
    key = {"id": identity_id, "section": section}
    row = conn.execute(text(
        "insert into user_profiles (identity_id, section, version) values (:id, :section, :version)"
        " on conflict (identity_id, section) do update set version = excluded.version, updated_at = now()"
        " where user_profiles.version < excluded.version returning section, version, updated_at"),
        {**key, "version": version}).mappings().first()
    if row is not None:
        return {**row, "changed": True}
    stored = conn.execute(text(
        "select section, version, updated_at from user_profiles where identity_id = :id and section = :section"),
        key).mappings().one()
    if stored["version"] > version:
        raise Conflict("stale_version", "A newer version of this section is already recorded",
                       details={"current": stored["version"]})
    return {**stored, "changed": False}


def list_sections(conn: Connection, identity_id: str) -> list[dict]:
    """The person's recorded sections, in ``VAULT_SECTIONS`` order."""
    rows = conn.execute(text("select section, version, updated_at from user_profiles where identity_id = :id"),
                        {"id": identity_id}).mappings()
    return sorted((dict(row) for row in rows), key=lambda row: VAULT_SECTIONS.index(row["section"]))
