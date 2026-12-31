"""QR login: the ``qr_sessions`` rows, and the signed payload a QR code carries.

A browser asks for a QR session and shows its payload as a QR code. A signed-in person's phone
reads it, is shown who is asking, and approves or denies it. The browser polls with its poll
secret and gets the tokens once.

- The nonce and the poll secret are 32 random bytes each, base64url; only their SHA-256 is kept,
  and the ``qrs_`` id names the row. They and the payload never reach logs, events, audit details
  or error messages.
- The payload is a JWS signed with the current token-signing key: header ``typ``
  ``aalai-qr+jwt``, claims ``aud`` (``aalai-qr``), ``qrs``, ``nonce`` and ``exp``. With that
  audience, and no issuer, subject or issue time, no service takes it for an access token. It is
  verified against this service's key set with ES256 only; every failure is the one 400
  ``invalid_qr``.
- A QR session lasts ``qr_ttl_s`` (120 s) by the service's clock, checked on every read: a session
  found past it is marked ``expired``. Its payload stays verifiable ``PAYLOAD_GRACE_S`` longer,
  so a QR code scanned a little late is answered 410 ``qr_expired`` (show a new one) rather than
  merely ``invalid_qr``.
- Each change of state is one conditional ``UPDATE``: of racing answers, and of racing polls of
  an approved session, exactly one wins.
- An approval is good only while the approver's session is: a poll consumes it only if that
  session is not revoked (in the shared revocation store, 503 if it cannot be read, and in the
  database) and has not ended. Otherwise the approval is void, and the QR session is marked
  expired. The session it signs in ends no later than the approver's.
- The requester's IP and user agent are kept in this table only, to show the person asked.
"""
from __future__ import annotations

import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

import jwt
from jwt.algorithms import ECAlgorithm
from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.errors import AalaiError, Conflict, NotFound
from aalai_common.ids import is_valid_id, new_id
from aalai_common.tokens import Principal, SessionRevocations

from .keys import TokenKeys
from .sessions import token_hash

PAYLOAD_TYPE = "aalai-qr+jwt"
PAYLOAD_AUDIENCE = "aalai-qr"
PAYLOAD_GRACE_S = 300
SECRET_BYTES = 32
MAX_PAYLOAD_LENGTH = 2048  # several times a real payload; anything longer is not looked at
MAX_SECRET_LENGTH = 512  # far above a real poll secret; anything longer names no session
NO_HASH = "0" * 64  # what a poll for no session is compared with, so it takes as long as a wrong secret
SESSION_COLUMNS = "id, status, client_id, requester_ip, requester_user_agent, created_at, expires_at"


def invalid_qr() -> AalaiError:
    return AalaiError("invalid_qr", "This QR code is not valid", status=400)


def qr_expired() -> AalaiError:
    return AalaiError("qr_expired", "This QR code has expired; show a new one", status=410)


def qr_not_pending() -> Conflict:
    return Conflict("qr_not_pending", "This QR code has already been answered")


def qr_consumed() -> AalaiError:
    return AalaiError("qr_consumed", "This QR sign-in is already complete", status=410)


@dataclass(frozen=True)
class NewQrSession:
    qr_session_id: str
    nonce: str
    poll_secret: str
    qr_payload: str


@dataclass(frozen=True)
class QrSession:
    """A QR session as read: its ``status`` is ``expired`` once its time is up."""

    id: str
    status: str
    client_id: str | None
    requester_ip: str | None
    requester_user_agent: str | None
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class Approval:
    """An approved QR session, just consumed: who approved it, for which application and browser, and
    when the session they approved it from ends."""

    qr_session_id: str
    approved_by: str
    client_id: str | None
    requester_user_agent: str | None
    approver_expires_at: datetime


@dataclass(frozen=True)
class Polled:
    """What a poll found; ``approval`` only for the one poll that consumed the approved session."""

    status: str
    approval: Approval | None = None


def _secret() -> str:
    return secrets.token_urlsafe(SECRET_BYTES)


def _current(conn: Connection, row, now: datetime) -> QrSession:
    """The session in ``row``, marked expired if its time is up and it was still waiting or approved."""
    status = row.status
    if status in ("pending", "approved") and row.expires_at <= now:
        conn.execute(text(
            "update qr_sessions set status = 'expired'"
            " where id = :id and status in ('pending', 'approved') and expires_at <= :now"),
            {"id": row.id, "now": now})
        status = "expired"
    return QrSession(id=row.id, status=status, client_id=row.client_id, requester_ip=row.requester_ip,
                     requester_user_agent=row.requester_user_agent, created_at=row.created_at,
                     expires_at=row.expires_at)


class QrSessions:
    def __init__(self, keys: TokenKeys, revocations: SessionRevocations, *, ttl_s: int):
        self.keys = keys
        self.revocations = revocations
        self.ttl_s = ttl_s

    def create(self, conn: Connection, *, client_id: str | None, ip: str | None, user_agent: str | None,
               now: datetime) -> NewQrSession:
        """A pending QR session for the browser at ``ip`` with ``user_agent``, to sign in to ``client_id``."""
        qr_session_id, nonce, poll_secret = new_id("qrs"), _secret(), _secret()
        expires_at = now + timedelta(seconds=self.ttl_s)
        conn.execute(text(
            "insert into qr_sessions (id, nonce_hash, poll_secret_hash, client_id, requester_ip,"
            " requester_user_agent, created_at, expires_at)"
            " values (:id, :nonce_hash, :poll_secret_hash, :client_id, :ip, :user_agent, :now, :expires_at)"),
            {"id": qr_session_id, "nonce_hash": token_hash(nonce), "poll_secret_hash": token_hash(poll_secret),
             "client_id": client_id, "ip": ip, "user_agent": user_agent, "now": now, "expires_at": expires_at})
        return NewQrSession(qr_session_id=qr_session_id, nonce=nonce, poll_secret=poll_secret,
                            qr_payload=self._sign(qr_session_id, nonce, expires_at))

    def _sign(self, qr_session_id: str, nonce: str, expires_at: datetime) -> str:
        key = self.keys.signer()  # as access tokens are signed
        claims = {"aud": PAYLOAD_AUDIENCE, "qrs": qr_session_id, "nonce": nonce,
                  "exp": int(expires_at.timestamp()) + PAYLOAD_GRACE_S}
        return jwt.encode(claims, key.private_key, algorithm="ES256", headers={"typ": PAYLOAD_TYPE, "kid": key.kid})

    def _claims(self, qr_payload: str, now: datetime) -> dict:
        """The claims of a payload this service signed for QR login, before its ``exp``; else ``invalid_qr``."""
        if len(qr_payload) > MAX_PAYLOAD_LENGTH:
            raise invalid_qr()
        try:
            header = jwt.get_unverified_header(qr_payload)
            if header.get("typ") != PAYLOAD_TYPE or header.get("alg") != "ES256":
                raise invalid_qr()
            jwk = next((k for k in self.keys.jwks()["keys"] if k["kid"] == header.get("kid")), None)
            if jwk is None:
                raise invalid_qr()
            # exp is checked below, by this service's clock
            claims = jwt.decode(qr_payload, ECAlgorithm.from_jwk(json.dumps(jwk)), algorithms=["ES256"],
                                audience=PAYLOAD_AUDIENCE,
                                options={"require": ["aud", "exp", "qrs", "nonce"], "verify_exp": False,
                                         "strict_aud": True})
        except jwt.PyJWTError:
            raise invalid_qr() from None
        if not isinstance(claims["exp"], int) or claims["exp"] <= now.timestamp():
            raise invalid_qr()
        if not (isinstance(claims["qrs"], str) and isinstance(claims["nonce"], str)):
            raise invalid_qr()
        return claims

    def find(self, conn: Connection, qr_payload: str, *, now: datetime) -> QrSession:
        """The QR session a payload names: 400 ``invalid_qr`` unless the payload is valid and its nonce
        the session's. A session whose time is up is marked expired here."""
        claims = self._claims(qr_payload, now)
        row = None
        if is_valid_id(claims["qrs"], "qrs"):
            row = conn.execute(text(f"select {SESSION_COLUMNS}, nonce_hash from qr_sessions where id = :id"),
                               {"id": claims["qrs"]}).first()
        if row is None or not hmac.compare_digest(row.nonce_hash, token_hash(claims["nonce"])):
            raise invalid_qr()
        return _current(conn, row, now)

    def decide(self, conn: Connection, qr_session_id: str, *, approve: bool, approver: Principal,
               now: datetime) -> bool:
        """Approve or deny a waiting session as ``approver``. ``False`` if it was answered (or ran out) first."""
        return conn.execute(text(
            "update qr_sessions set status = :status, approved_by = :approved_by,"
            " approver_session_id = :approver_session_id, decided_at = :now"
            " where id = :id and status = 'pending' and expires_at > :now"),
            {"status": "approved" if approve else "denied", "approved_by": approver.sub,
             "approver_session_id": approver.sid, "now": now, "id": qr_session_id}).rowcount == 1

    def poll(self, conn: Connection, qr_session_id: str, poll_secret: str, *, now: datetime) -> Polled:
        """What the browser's poll finds; an approved session is consumed by the one poll that wins it.

        404 ``not_found`` alike for an unknown session and a wrong poll secret.
        """
        digest, row = token_hash(poll_secret), None
        if is_valid_id(qr_session_id, "qrs") and len(poll_secret) <= MAX_SECRET_LENGTH:
            row = conn.execute(text(f"select {SESSION_COLUMNS}, poll_secret_hash, approver_session_id"
                                    " from qr_sessions where id = :id"), {"id": qr_session_id}).first()
        if not hmac.compare_digest(row.poll_secret_hash if row else NO_HASH, digest) or row is None:
            raise NotFound()
        found = _current(conn, row, now)
        if found.status != "approved":
            return Polled(found.status)
        approval = self.consume(conn, qr_session_id, row.approver_session_id, now=now)
        if approval is not None:
            return Polled("approved", approval)
        # A racing poll consumed it first; or the approver's session has ended, which voids the approval.
        voided = conn.execute(text("update qr_sessions set status = 'expired' where id = :id and status = 'approved'"),
                              {"id": qr_session_id}).rowcount == 1
        status = "expired" if voided else conn.execute(
            text("select status from qr_sessions where id = :id"), {"id": qr_session_id}).scalar()
        return Polled("consumed" if status == "consumed" else "expired")

    def consume(self, conn: Connection, qr_session_id: str, approver_session_id: str | None, *,
                now: datetime) -> Approval | None:
        """Approved → consumed, for one caller only, and only while the approver's session is live (not
        revoked, in the shared store or the database, and not ended): its approval, or ``None``.

        503 ``session_store_unavailable`` if the revocation store cannot be read.
        """
        if approver_session_id is None or self.revocations.is_revoked(approver_session_id):
            return None
        won = conn.execute(text(
            "update qr_sessions q set status = 'consumed', consumed_at = :now from sessions s"
            " where q.id = :id and q.status = 'approved' and q.expires_at > :now"
            " and s.id = q.approver_session_id and s.revoked_at is null and s.expires_at > :now"
            " returning q.approved_by, q.client_id, q.requester_user_agent, s.expires_at as approver_expires_at"),
            {"id": qr_session_id, "now": now}).first()
        if won is None:
            return None
        return Approval(qr_session_id=qr_session_id, approved_by=won.approved_by, client_id=won.client_id,
                        requester_user_agent=won.requester_user_agent, approver_expires_at=won.approver_expires_at)

    def issued(self, conn: Connection, qr_session_id: str, session_id: str) -> None:
        """Record the session a consumed QR session signed in."""
        conn.execute(text("update qr_sessions set issued_session_id = :session_id where id = :id"),
                     {"session_id": session_id, "id": qr_session_id})
