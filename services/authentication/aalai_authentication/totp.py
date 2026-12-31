"""TOTP (RFC 6238), an optional second factor: enrolling, confirming, and checking a code.

The secret is 160 random bits (base32), shown only in the answer to the enrolment and kept in
``authenticators.secret_enc``, encrypted with a key derived for ``authentication:totp:v1``
(``aad`` = the authenticator id). It never reaches logs, events, audit records or errors.

Codes are 6 digits for 30 s steps (SHA-1), as every authenticator app makes them. A code is
accepted for its step or the one either side (±30 s), and a step works once: it is written to
``last_used_step`` by a conditional update (``last_used_step < :step``) in the caller's unit of
work, so a replayed code fails, and of two racing requests with one code, one passes.

A person has at most one TOTP in use (confirmed) and one waiting for confirmation. A new
enrolment replaces the waiting one at once; the one in use is replaced only when the new one is
confirmed.
"""
from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from datetime import datetime

import pyotp
from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import AalaiError, Conflict
from aalai_common.ids import is_valid_id, new_id
from aalai_common.keys import FieldCipher

TOTP_KEY_LABEL = "authentication:totp:v1"  # encrypts the secrets
ISSUER = "AALAI"  # what an authenticator app shows the account under, beside the AALAI ID
STEP_S = 30
WINDOW = 1  # steps either side of the current one
CODE = re.compile(r"[0-9]{6}")


class InvalidTotpCode(AalaiError):
    default_code, default_status = "invalid_totp_code", 400

    def __init__(self):
        super().__init__(message="The code is not valid; enter the newest code your authenticator app shows")


@dataclass(frozen=True)
class Enrolment:
    authenticator_id: str
    secret: str  # shown once
    otpauth_uri: str


def otpauth_uri(identity_id: str, secret: str) -> str:
    """What an authenticator app takes (as a QR code or typed in): no personal value, only the AALAI ID."""
    return f"otpauth://totp/{ISSUER}:{identity_id}?secret={secret}&issuer={ISSUER}"


def _step(now: datetime) -> int:
    return int(now.timestamp() // STEP_S)


class Totp:
    def __init__(self, cipher: FieldCipher):
        self.cipher = cipher

    def enroll(self, conn: Connection, identity_id: str, *, now: datetime) -> Enrolment:
        """A new TOTP waiting for confirmation, in place of any other one waiting."""
        conn.execute(text(
            "update authenticators set revoked_at = :now where identity_id = :identity_id and type = 'totp'"
            " and confirmed_at is null and revoked_at is null"), {"now": now, "identity_id": identity_id})
        authenticator_id, secret = new_id("atr"), pyotp.random_base32()  # 32 characters: 160 bits
        conn.execute(text(
            "insert into authenticators (id, identity_id, type, secret_enc, created_at)"
            " values (:id, :identity_id, 'totp', :secret_enc, :now)"),
            {"id": authenticator_id, "identity_id": identity_id, "now": now,
             "secret_enc": self.cipher.encrypt(secret, aad=authenticator_id)})
        return Enrolment(authenticator_id, secret, otpauth_uri(identity_id, secret))

    def confirm(self, conn: Connection, identity_id: str, code: str, *, now: datetime,
                session_id: str | None = None) -> str:
        """Put the waiting TOTP in use with one of its codes, in place of the one in use: its id.

        409 ``totp_not_enrolled`` if none is waiting; 400 ``InvalidTotpCode`` for a wrong code.
        ``session_id``: the session confirming it, if it is the person's first second factor.
        """
        waiting = conn.execute(text(
            "select id, secret_enc, last_used_step from authenticators where identity_id = :identity_id"
            " and type = 'totp' and confirmed_at is null and revoked_at is null"),
            {"identity_id": identity_id}).first()
        if waiting is None:
            raise Conflict("totp_not_enrolled", "There is no TOTP enrolment to confirm; enrol first")
        if not self._use(conn, waiting, code, now=now, confirming=True):
            raise InvalidTotpCode()
        conn.execute(text("update authenticators set session_id = :session_id where id = :id"),
                     {"session_id": session_id, "id": waiting.id})
        conn.execute(text(
            "update authenticators set revoked_at = :now where identity_id = :identity_id and type = 'totp'"
            " and confirmed_at is not null and revoked_at is null and id <> :id"),
            {"now": now, "identity_id": identity_id, "id": waiting.id})
        return waiting.id

    def verify(self, conn: Connection, identity_id: str, code: str, *, now: datetime) -> bool:
        """Use a code of the person's TOTP in use, as a second factor. ``False`` for a wrong one, or none."""
        held = conn.execute(text(
            "select id, secret_enc, last_used_step from authenticators where identity_id = :identity_id"
            " and type = 'totp' and confirmed_at is not null and revoked_at is null"),
            {"identity_id": identity_id}).first()
        return held is not None and self._use(conn, held, code, now=now, confirming=False)

    def _use(self, conn: Connection, row, code: str, *, now: datetime, confirming: bool) -> bool:
        """Use up the step ``code`` is for, if it is in the window and later than the last one used."""
        code = "".join(code.split())  # apps show "123 456"
        if not CODE.fullmatch(code):
            return False
        totp = pyotp.TOTP(self.cipher.decrypt(row.secret_enc, aad=row.id))
        current = _step(now)
        step = next((s for s in range(current - WINDOW, current + WINDOW + 1)
                     if (row.last_used_step is None or s > row.last_used_step)
                     and hmac.compare_digest(totp.generate_otp(s), code)), None)
        if step is None:
            return False
        # Conditional, so a step another request used meanwhile is not used again.
        when = "confirmed_at" if confirming else "last_used_at"
        return conn.execute(text(
            f"update authenticators set last_used_step = :step, {when} = :now where id = :id and revoked_at is null"
            " and (last_used_step is null or last_used_step < :step)"),
            {"step": step, "now": now, "id": row.id}).rowcount == 1


def totp_enabled(conn: Connection, identity_id: str) -> bool:
    """Whether the person has a TOTP in use: then a sign-in with a code asks for a second factor."""
    return conn.execute(text(
        "select 1 from authenticators where identity_id = :identity_id and type = 'totp'"
        " and confirmed_at is not null and revoked_at is null"), {"identity_id": identity_id}).first() is not None


def totp_status(conn: Connection, identity_id: str) -> dict:
    """``{"enabled", "id", "confirmed_at"}`` of the TOTP in use; one waiting for confirmation is not shown."""
    row = conn.execute(text(
        "select id, confirmed_at from authenticators where identity_id = :identity_id and type = 'totp'"
        " and confirmed_at is not null and revoked_at is null"), {"identity_id": identity_id}).first()
    return {"enabled": row is not None, "id": row.id if row else None, "confirmed_at": row.confirmed_at if row else None}


def revoke_totp(conn: Connection, identity_id: str, authenticator_id: str, *, now: datetime) -> bool:
    """Remove one of the person's TOTPs, in use or waiting. ``False`` if unknown, removed, or someone else's."""
    if not is_valid_id(authenticator_id, "atr"):
        return False
    return conn.execute(text(
        "update authenticators set revoked_at = :now where id = :id and identity_id = :identity_id"
        " and type = 'totp' and revoked_at is null"),
        {"now": now, "id": authenticator_id, "identity_id": identity_id}).rowcount == 1
