"""Verified email addresses and mobile numbers: one owner each, stored encrypted.

The values are personal data: they never reach errors, logs, events or audit records.
"""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Connection, RowMapping

from aalai_common.errors import Conflict, NotFound, ValidationFailed
from aalai_common.identifiers import mask_identifier, normalize_identifier
from aalai_common.ids import new_id
from aalai_common.keys import FieldCipher, LocalKeyManager, blind_index

CONTACT_TYPES = ("email", "mobile")  # the order "verified" lists them in


def verified_types(contacts: list[RowMapping]) -> list[str]:
    """The types among ``contacts`` (rows of ``IdentifierVault.verified``), in ``CONTACT_TYPES`` order."""
    held = {c["type"] for c in contacts}
    return [t for t in CONTACT_TYPES if t in held]


def normalize(type: str, value: str) -> str:
    """The one stored spelling of ``value``; 422 ``invalid_identifier`` if it is not a valid one."""
    try:
        normalized = normalize_identifier(type, value)
        normalized.encode()  # a lone surrogate cannot be encrypted or indexed
    except ValueError:
        raise ValidationFailed("invalid_identifier",
                               "A valid email address or mobile number is required") from None
    return normalized


class IdentifierVault:
    """The keys that hide identifiers at rest, and the only code that reads or writes their rows.

    ``type`` and ``normalized`` arguments come from ``normalize``.
    """

    def __init__(self, master_key_path: Path):
        keys = LocalKeyManager.load_or_create(master_key_path)
        self._cipher = FieldCipher(keys.derive("identity:identifier:v1"))
        self._index_key = keys.derive("identity:identifier-index:v1")

    def _index(self, type: str, normalized: str) -> str:
        return blind_index(self._index_key, f"{type}:{normalized}")

    def find(self, conn: Connection, type: str, normalized: str) -> RowMapping | None:
        """``id``, ``identity_id`` and the identity's ``status`` for whoever holds the identifier."""
        return conn.execute(text(
            "select c.id, c.identity_id, i.status from identity_credentials c"
            " join identities i on i.id = c.identity_id"
            " where c.type = :type and c.blind_index = :index"),
            {"type": type, "index": self._index(type, normalized)}).mappings().first()

    def add(self, conn: Connection, identity_id: str, type: str, normalized: str) -> tuple[str, bool]:
        """Give ``identity_id`` a verified identifier; returns ``(credential_id, created)``.

        409 ``identifier_taken`` if another identity holds it, also when it claimed it concurrently.
        """
        _lock_identity(conn, identity_id)
        credential_id = new_id("idc")
        inserted = conn.execute(text(
            "insert into identity_credentials"
            " (id, identity_id, type, value_enc, blind_index, verified_at, is_primary)"
            " values (:id, :identity_id, :type, :value_enc, :index, now(), not exists ("
            "   select 1 from identity_credentials where identity_id = :identity_id and type = :type))"
            " on conflict (type, blind_index) do nothing"),
            {"id": credential_id, "identity_id": identity_id, "type": type,
             "value_enc": self._cipher.encrypt(normalized, aad=f"{identity_id}:{type}"),
             "index": self._index(type, normalized)}).rowcount == 1
        if inserted:
            return credential_id, True
        held = self.find(conn, type, normalized)
        if held is None or held["identity_id"] != identity_id:
            raise Conflict("identifier_taken", "This identifier belongs to another identity")
        return held["id"], False

    def verified(self, conn: Connection, identity_id: str) -> list[RowMapping]:
        """``type`` and ``verified_at`` of the identity's identifiers, oldest first; no values."""
        return conn.execute(text(
            "select type, verified_at from identity_credentials"
            " where identity_id = :identity_id order by created_at, id"),
            {"identity_id": identity_id}).mappings().all()

    def masked(self, conn: Connection, identity_id: str) -> list[dict]:
        """The identity's identifiers, oldest first, with their values masked."""
        rows = conn.execute(text(
            "select id, type, value_enc, verified_at, is_primary from identity_credentials"
            " where identity_id = :identity_id order by created_at, id"),
            {"identity_id": identity_id}).mappings().all()
        return [{"id": r["id"], "type": r["type"],
                 "masked": mask_identifier(r["type"], self._cipher.decrypt(
                     r["value_enc"], aad=f"{identity_id}:{r['type']}")),
                 "verified_at": r["verified_at"], "is_primary": r["is_primary"]} for r in rows]


def remove_credential(conn: Connection, identity_id: str, credential_id: str) -> str:
    """Delete one of the identity's identifiers, never its last; returns the type removed.

    A removed primary is replaced by the oldest remaining identifier of the same type.
    """
    _lock_identity(conn, identity_id)
    rows = conn.execute(text(
        "select id, type, is_primary from identity_credentials"
        " where identity_id = :identity_id order by created_at, id"),
        {"identity_id": identity_id}).mappings().all()
    removed = next((r for r in rows if r["id"] == credential_id), None)
    if removed is None:
        raise NotFound()
    if len(rows) == 1:
        raise Conflict("last_identifier", "The last identifier cannot be removed")
    conn.execute(text("delete from identity_credentials where id = :id"), {"id": credential_id})
    successor = next((r for r in rows if r["id"] != credential_id and r["type"] == removed["type"]), None)
    if removed["is_primary"] and successor is not None:
        conn.execute(text("update identity_credentials set is_primary = true where id = :id"),
                     {"id": successor["id"]})
    return removed["type"]


def _lock_identity(conn: Connection, identity_id: str) -> None:
    """Serialise changes to one identity's identifiers: "primary" and "last" depend on the others."""
    if conn.execute(text("select 1 from identities where id = :id for no key update"),
                    {"id": identity_id}).first() is None:
        raise NotFound()
