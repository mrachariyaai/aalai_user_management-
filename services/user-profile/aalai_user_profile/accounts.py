"""A person's account row and preferences: JSON values, encrypted and bound to their identity."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.keys import FieldCipher, LocalKeyManager
from aalai_common.uow import UoW

ACCOUNT_KEY_LABEL = "user-profile:account:v1"
DEFAULT_ACCOUNT = {"display_name": None, "preferred_language": "en"}
DEFAULT_PREFERENCES = {"channels": ["in_app", "email", "sms"], "quiet_hours": None,
                       "notification_opt_outs": []}


def _account_aad(identity_id: str) -> str:
    return f"users:{identity_id}"


def _preferences_aad(identity_id: str) -> str:
    return f"user_preferences:{identity_id}"


class AccountStore:
    def __init__(self, master_key_path: Path):
        self._cipher = FieldCipher(LocalKeyManager.load_or_create(master_key_path).derive(ACCOUNT_KEY_LABEL))

    def ensure(self, conn: Connection, identity_id: str) -> bool:
        """Create the person's rows with the defaults, if missing. True only when this call created the
        account: it must then be audited, which ``create_if_missing`` does."""
        created = conn.execute(text(
            "insert into users (id, account_enc) values (:id, :enc) on conflict do nothing returning id"),
            {"id": identity_id, "enc": self._seal(DEFAULT_ACCOUNT, _account_aad(identity_id))}).first()
        conn.execute(text(
            "insert into user_preferences (identity_id, preferences_enc) values (:id, :enc)"
            " on conflict do nothing"),
            {"id": identity_id, "enc": self._seal(DEFAULT_PREFERENCES, _preferences_aad(identity_id))})
        return created is not None

    def read(self, conn: Connection, identity_id: str) -> dict | None:
        row = conn.execute(text(
            "select u.account_enc, p.preferences_enc, u.created_at, u.updated_at from users u"
            " join user_preferences p on p.identity_id = u.id where u.id = :id"),
            {"id": identity_id}).mappings().first()
        if row is None:
            return None
        account = self._open(row["account_enc"], _account_aad(identity_id), DEFAULT_ACCOUNT)
        preferences = self._open(row["preferences_enc"], _preferences_aad(identity_id), DEFAULT_PREFERENCES)
        return {"aalai_id": identity_id, **account, "preferences": preferences,
                "created_at": row["created_at"], "updated_at": row["updated_at"]}

    def update_account(self, conn: Connection, identity_id: str, changes: dict) -> list[str]:
        """Apply ``changes`` to the account; the sorted names of the fields that changed. The caller has
        ensured the rows exist. The row stays locked until commit, so concurrent edits do not overwrite."""
        stored = conn.execute(text("select account_enc from users where id = :id for update"),
                              {"id": identity_id}).scalar_one()
        aad = _account_aad(identity_id)
        account, fields = self._apply(stored, aad, DEFAULT_ACCOUNT, changes)
        if fields:
            conn.execute(text("update users set account_enc = :enc, updated_at = now() where id = :id"),
                         {"id": identity_id, "enc": self._seal(account, aad)})
        return fields

    def update_preferences(self, conn: Connection, identity_id: str, changes: dict) -> list[str]:
        """As ``update_account``, for the preferences."""
        stored = conn.execute(text(
            "select preferences_enc from user_preferences where identity_id = :id for update"),
            {"id": identity_id}).scalar_one()
        aad = _preferences_aad(identity_id)
        preferences, fields = self._apply(stored, aad, DEFAULT_PREFERENCES, changes)
        if fields:
            conn.execute(text("update user_preferences set preferences_enc = :enc, updated_at = now()"
                              " where identity_id = :id"),
                         {"id": identity_id, "enc": self._seal(preferences, aad)})
            conn.execute(text("update users set updated_at = now() where id = :id"), {"id": identity_id})
        return fields

    def _apply(self, token: str, aad: str, defaults: dict, changes: dict) -> tuple[dict, list[str]]:
        value = self._open(token, aad, defaults)
        fields = sorted(name for name, new in changes.items() if value[name] != new)
        return {**value, **changes}, fields

    def _seal(self, value: dict, aad: str) -> str:
        return self._cipher.encrypt(json.dumps(value), aad=aad)

    def _open(self, token: str, aad: str, defaults: dict) -> dict:
        """The stored value over the defaults: a row sealed before a field existed reads as that field's default (a
        copy, so that no caller can change the defaults)."""
        return {**copy.deepcopy(defaults), **json.loads(self._cipher.decrypt(token, aad=aad))}


def create_if_missing(uow: UoW, accounts: AccountStore, identity_id: str, trigger: str) -> None:
    """``ensure``, auditing ``user_profile.account.created`` in the same unit of work if it created one."""
    if accounts.ensure(uow.conn, identity_id):
        uow.audit("user_profile.account.created", details={"trigger": trigger})
