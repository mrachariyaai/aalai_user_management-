"""A person's account row and preferences: JSON values, encrypted and bound to their identity."""
from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.keys import FieldCipher, LocalKeyManager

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
        account: the caller then audits ``user_profile.account.created`` in the same unit of work."""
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
        account = self._open(row["account_enc"], _account_aad(identity_id))
        preferences = self._open(row["preferences_enc"], _preferences_aad(identity_id))
        return {"aalai_id": identity_id, **account, "preferences": preferences,
                "created_at": row["created_at"], "updated_at": row["updated_at"]}

    def _seal(self, value: dict, aad: str) -> str:
        return self._cipher.encrypt(json.dumps(value), aad=aad)

    def _open(self, token: str, aad: str) -> dict:
        return json.loads(self._cipher.decrypt(token, aad=aad))
