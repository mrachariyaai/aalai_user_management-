"""Who may change a person's sign-in factors (passkeys, TOTP, recovery codes), and when.

Once a person holds a second factor (a TOTP in use, or any passkey), changing any of their factors
needs a multi-factor session (``mfa`` in its ``amr``); otherwise one factor alone could replace or
remove the other. Before that, any session of theirs may.

Changes to one person's factors are made one at a time: each takes a transaction-scoped advisory
lock for the person before the check, so what the check found holds until the change commits.
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import Forbidden
from aalai_common.tokens import Principal


def holds_second_factor(conn: Connection, identity_id: str) -> bool:
    return conn.execute(text(
        "select 1 from authenticators where identity_id = :identity_id and revoked_at is null"
        " and (type = 'passkey' or (type = 'totp' and confirmed_at is not null)) limit 1"),
        {"identity_id": identity_id}).first() is not None


def guard_factor_change(conn: Connection, principal: Principal) -> None:
    """First in a transaction that changes the person's factors: 403 ``mfa_required`` if it may not."""
    conn.execute(text("select pg_advisory_xact_lock(hashtext('aalai.authenticators.' || :identity_id))"),
                 {"identity_id": principal.sub})
    if "mfa" not in principal.amr and holds_second_factor(conn, principal.sub):
        raise Forbidden("mfa_required", "Sign in with a second factor to change your sign-in factors")
