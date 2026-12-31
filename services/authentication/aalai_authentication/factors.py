"""Who may change a person's sign-in factors (passkeys, TOTP, recovery codes, identifiers), and when.

Once a person holds a second factor (a TOTP in use, or any passkey), changing any of their factors
needs a multi-factor session (``mfa`` in its ``amr``) or a recovery session (``recovery``: account
recovery, which a person who lost the second factor needs to replace it); otherwise one factor alone
could replace or remove the other. Before that, adding a factor (enrolling or confirming a TOTP,
registering a passkey, recovery codes, an email address or mobile number, each of which signs in and
recovers the account) needs a session started within ``factor_setup_max_age_s`` (600 s), as the
sessions table has it, not the access token: an old session, as a stolen token or a device left
signed in may hold one, cannot add a factor of its own to the account. A recovery session is such a
session while it is new, as any other is. A session from a QR sign-in (``qr`` in its ``amr``) never
may: no factor was proved on its device, only approved from another session, so a stolen token
could otherwise approve itself a fresh one. Removing a factor needs neither, but for an identifier:
removing one is guarded as adding one is, since a stolen fresh token could otherwise add the thief's
and remove every one of the person's own, and a one-factor session could end the second-channel
recovery of a person holding a second factor. A first second factor
(a TOTP confirmed, or a passkey registered) also ends the recovery codes another session made
(``mfa.end_codes_of_other_sessions``): a fresh session's stolen token could have made them.

Changes to one person's factors are made one at a time: each takes a transaction-scoped advisory
lock for the person before the check, so what the check found holds until the change commits.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import Forbidden
from aalai_common.tokens import Principal


# Either in a session's amr lets it change factors once a second factor is held. PLATFORM routes
# (aalai_common.access) still need "mfa" itself: a recovery proves no second factor.
MAY_CHANGE_FACTORS = ("mfa", "recovery")


def holds_second_factor(conn: Connection, identity_id: str) -> bool:
    return conn.execute(text(
        "select 1 from authenticators where identity_id = :identity_id and revoked_at is null"
        " and (type = 'passkey' or (type = 'totp' and confirmed_at is not null)) limit 1"),
        {"identity_id": identity_id}).first() is not None


def _one_at_a_time(conn: Connection, principal: Principal) -> None:
    conn.execute(text("select pg_advisory_xact_lock(hashtext('aalai.authenticators.' || :identity_id))"),
                 {"identity_id": principal.sub})


def _may_change_factors(principal: Principal) -> bool:
    return any(method in principal.amr for method in MAY_CHANGE_FACTORS)


def _mfa_required() -> Forbidden:
    return Forbidden("mfa_required", "Sign in with a second factor to change your sign-in factors")


def _reauthentication_required() -> Forbidden:
    return Forbidden("reauthentication_required", "Sign in again to add a first factor")


def guard_factor_change(conn: Connection, principal: Principal) -> None:
    """First in a transaction that removes one of the person's factors: 403 ``mfa_required`` if it may not."""
    _one_at_a_time(conn, principal)
    if not _may_change_factors(principal) and holds_second_factor(conn, principal.sub):
        raise _mfa_required()


def guard_factor_setup(conn: Connection, principal: Principal, *, now: datetime, max_age_s: int) -> None:
    """First in a transaction that adds a factor for the person, or removes an identifier: 403 if it may not.

    ``mfa_required`` once they hold a second factor, as for any change; before that,
    ``reauthentication_required`` for a QR sign-in's session, and unless this session started at
    most ``max_age_s`` before ``now``.
    """
    _one_at_a_time(conn, principal)
    if holds_second_factor(conn, principal.sub):
        if not _may_change_factors(principal):
            raise _mfa_required()
        return
    if "qr" in principal.amr:  # approved from another session: nothing was proved on this device
        raise _reauthentication_required()
    started = conn.execute(text("select created_at from sessions where id = :sid and identity_id = :identity_id"),
                           {"sid": principal.sid, "identity_id": principal.sub}).scalar()
    if started is None or (now - started).total_seconds() > max_age_s:
        raise _reauthentication_required()
