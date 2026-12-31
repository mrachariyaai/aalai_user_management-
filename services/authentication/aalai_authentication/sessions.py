"""Sessions and their refresh tokens.

A refresh token is 32 random bytes, base64url. Only its SHA-256 is stored, and it never reaches
logs, events or audit records. Every use rotates it. A rotated token presented again within the
grace period is a 409 (two tabs refreshing at once); later, it can only be a copy, and the whole
session is revoked.

A revocation is written to the shared revocation store, which every service checks, before the
database row: if the store cannot be written, the request fails (503) and nothing changes.

Rows are locked session first, then refresh token, everywhere, so that work on one session queues
and never deadlocks.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Callable, Literal

from pydantic import BaseModel
from sqlalchemy import text

from aalai_common.context import RequestContext
from aalai_common.db import Database
from aalai_common.errors import Conflict, Unauthorized, ValidationFailed
from aalai_common.events import CloudEvent
from aalai_common.ids import is_valid_id, new_id
from aalai_common.tokens import Principal, SessionRevocations
from aalai_common.uow import UoW, unit_of_work

from .settings import AuthSettings


TOKEN_BYTES = 32
MAX_TOKEN_LENGTH = 512  # far above a real token; anything longer is not looked up
REVOCATION_TTL_S = 900  # outlives every access token of the session
SWEEP_BATCH = 500
KIND_BY_PREFIX = {"usr": "user", "agt": "agent", "app": "application"}


class Rotation(BaseModel):
    session_id: str
    identity_id: str
    kind: Literal["user", "agent", "application"]
    client_id: str | None
    amr: list[str]
    refresh_token: str  # the new one
    device_id: str | None
    scope: str | None = None  # what an application's session was granted; None for AALAI's own


class RefreshTokenReused(Unauthorized):
    """A rotated refresh token presented after the grace period. ``refresh`` revokes the session."""

    def __init__(self, session_id: str):
        super().__init__("refresh_token_reused", "This refresh token was already used; the session is signed out")
        self.session_id = session_id


def utc(clock: Callable[[], float]) -> datetime:
    return datetime.fromtimestamp(clock(), timezone.utc)


def identity_kind(identity_id: str) -> str:
    """``user``, ``agent`` or ``application``, from the AALAI ID's prefix. Only these sign in."""
    kind = KIND_BY_PREFIX.get(identity_id.split("_", 1)[0]) if is_valid_id(identity_id) else None
    if kind is None:
        raise ValueError("only users, agents and applications have sessions")
    return kind


def token_hash(token: str) -> str:
    # surrogatepass: a malformed token is merely an unknown one, not an error
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _new_refresh_token() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_BYTES)).rstrip(b"=").decode()


def _invalid() -> Unauthorized:
    return Unauthorized("invalid_refresh_token", "The refresh token is not valid; sign in again")


def _insert_refresh_token(uow: UoW, session_id: str, *, parent_id: str | None, now: datetime,
                          session_expires_at: datetime, settings: AuthSettings) -> str:
    token = _new_refresh_token()
    uow.conn.execute(text(
        "insert into refresh_tokens (id, session_id, token_hash, parent_id, created_at, expires_at)"
        " values (:id, :session_id, :hash, :parent_id, :now, :expires_at)"),
        {"id": new_id("rft"), "session_id": session_id, "hash": token_hash(token), "parent_id": parent_id,
         "now": now, "expires_at": min(now + timedelta(seconds=settings.refresh_idle_ttl_s), session_expires_at)})
    return token


def start_session(uow: UoW, *, identity_id: str, device_id: str | None, amr: list[str], client_id: str | None,
                  ip: str | None, user_agent: str | None, now: datetime,
                  settings: AuthSettings, not_after: datetime | None = None, scope: str | None = None,
                  issue_refresh: bool = True) -> tuple[str, str | None]:
    """A new session and its first refresh token: ``(session id, refresh token)``.

    It ends ``session_max_age_s`` from ``now``, or at ``not_after`` if that is sooner. ``scope`` is
    what an application's session was granted, kept for every refresh. ``issue_refresh=False``
    starts a session that cannot be refreshed (client credentials): its refresh token is ``None``.
    """
    identity_kind(identity_id)
    session_id = new_id("ses")
    expires_at = now + timedelta(seconds=settings.session_max_age_s)
    if not_after is not None:
        expires_at = min(expires_at, not_after)
    uow.conn.execute(text(
        "insert into sessions (id, identity_id, device_id, client_id, amr, scope, ip, user_agent, created_at,"
        " last_seen_at, expires_at)"
        " values (:id, :identity_id, :device_id, :client_id, :amr, :scope, :ip, :user_agent, :now, :now,"
        " :expires_at)"),
        {"id": session_id, "identity_id": identity_id, "device_id": device_id, "client_id": client_id,
         "amr": list(amr), "scope": scope, "ip": ip, "user_agent": user_agent, "now": now,
         "expires_at": expires_at})
    if not issue_refresh:
        return session_id, None
    token = _insert_refresh_token(uow, session_id, parent_id=None, now=now, session_expires_at=expires_at,
                                  settings=settings)
    return session_id, token


def record_login(uow: UoW, *, identity_id: str | None, method: str, result: str, now: datetime,
                 reason: str | None = None, device_id: str | None = None) -> None:
    """One ``login_events`` row for a sign-in attempt, with the request's IP and user agent.

    ``identity_id`` is null when the attempt named nobody known; ``reason`` is an error code.
    """
    uow.conn.execute(text(
        "insert into login_events (id, identity_id, method, result, reason, device_id, ip, user_agent, occurred_at)"
        " values (:id, :identity_id, :method, :result, :reason, :device_id, :ip, :user_agent, :now)"),
        {"id": new_id("lge"), "identity_id": identity_id, "method": method, "result": result, "reason": reason,
         "device_id": device_id, "ip": uow.ctx.ip, "user_agent": uow.ctx.user_agent, "now": now})


def rotate(uow: UoW, refresh_token: str, *, client_id: str | None, now: datetime,
           settings: AuthSettings) -> Rotation:
    """Exchange a refresh token, issued to ``client_id``, for the next one.

    401 ``invalid_refresh_token``: unknown, expired, revoked, or issued to another client.
    409 ``refresh_token_already_rotated``: rotated less than the grace period ago.
    401 ``refresh_token_reused`` (``RefreshTokenReused``): rotated before that; nothing is changed here.
    """
    if not refresh_token or len(refresh_token) > MAX_TOKEN_LENGTH:
        raise _invalid()
    conn, digest = uow.conn, token_hash(refresh_token)
    session_id = conn.execute(text("select session_id from refresh_tokens where token_hash = :hash"),
                              {"hash": digest}).scalar()
    if session_id is None:
        raise _invalid()
    session = conn.execute(text(
        "select identity_id, device_id, client_id, amr, scope, expires_at, revoked_at from sessions"
        " where id = :id for update"), {"id": session_id}).mappings().one()
    token = conn.execute(text(
        "select id, expires_at, rotated_at, revoked_at from refresh_tokens where token_hash = :hash for update"),
        {"hash": digest}).mappings().one()
    if session["client_id"] != client_id:
        raise _invalid()  # bound to the client it was issued to, and does nothing anywhere else
    if session["revoked_at"] is not None or token["revoked_at"] is not None or session["expires_at"] <= now:
        raise _invalid()
    if token["rotated_at"] is not None:
        if now - token["rotated_at"] <= timedelta(seconds=settings.refresh_reuse_grace_s):
            raise Conflict("refresh_token_already_rotated",
                           "This refresh token was just used; use the one that replaced it")
        raise RefreshTokenReused(session_id)
    if token["expires_at"] <= now:
        raise _invalid()
    new_token = _insert_refresh_token(uow, session_id, parent_id=token["id"], now=now,
                                      session_expires_at=session["expires_at"], settings=settings)
    conn.execute(text("update refresh_tokens set rotated_at = :now where id = :id"),
                 {"now": now, "id": token["id"]})
    conn.execute(text("update sessions set last_seen_at = :now where id = :id"), {"now": now, "id": session_id})
    return Rotation(session_id=session_id, identity_id=session["identity_id"],
                    kind=identity_kind(session["identity_id"]), client_id=session["client_id"],
                    amr=list(session["amr"]), refresh_token=new_token, device_id=session["device_id"],
                    scope=session["scope"])


def revoke_session(uow: UoW, revocations: SessionRevocations, session_id: str, reason: str) -> bool:
    """Sign a session out everywhere. ``False`` if it is unknown or already revoked.

    The shared revocation store is written first: if that fails (503), the row is left as it was.
    """
    row = uow.conn.execute(text(
        "select identity_id from sessions where id = :id and revoked_at is null for update"),
        {"id": session_id}).first()
    if row is None:
        return False
    revocations.revoke(session_id, ttl_s=REVOCATION_TTL_S)
    uow.conn.execute(text("update sessions set revoked_at = now(), revoke_reason = :reason where id = :id"),
                     {"reason": reason, "id": session_id})
    uow.conn.execute(text(
        "update refresh_tokens set revoked_at = now() where session_id = :id and revoked_at is null"),
        {"id": session_id})
    uow.emit("session.revoked", {"session_id": session_id, "identity_id": row.identity_id, "reason": reason})
    return True


def refresh(db: Database, ctx: RequestContext, revocations: SessionRevocations, refresh_token: str, *,
            client_id: str | None, now: datetime, settings: AuthSettings) -> Rotation:
    """``rotate`` in its own unit of work, audited with the session's person as the actor.

    A reused token revokes its session, in a transaction of its own (the rotation's rolls back),
    raises ``security.detected`` and is audited as denied; then ``RefreshTokenReused`` propagates.
    """
    try:
        with unit_of_work(db, ctx) as uow:
            rotation = rotate(uow, refresh_token, client_id=client_id, now=now, settings=settings)
            ctx.principal = Principal(sub=rotation.identity_id, kind=rotation.kind, sid=rotation.session_id,
                                      client_id=rotation.client_id, amr=rotation.amr,
                                      scopes=(rotation.scope or "").split())
            uow.audit("auth.token.refreshed", resource_type="session", resource_id=rotation.session_id)
    except RefreshTokenReused as reused:
        with unit_of_work(db, ctx) as uow:
            revoke_session(uow, revocations, reused.session_id, "refresh_token_reuse")
            uow.emit("security.detected", {"kind": "refresh_token_reuse", "severity": "high",
                                           "session_id": reused.session_id})
            uow.audit("auth.refresh_token.reused", resource_type="session", resource_id=reused.session_id,
                      result="denied", reason=reused.code)
        raise
    return rotation


def device_revoked_handler(revocations: SessionRevocations) -> Callable[[UoW, CloudEvent], None]:
    def on_device_revoked(uow: UoW, event: CloudEvent) -> None:
        """Sign out every session of a device its owner revoked."""
        if event.source != "identity":
            raise ValidationFailed("source_mismatch", "Only the identity service may report a revoked device",
                                   details={"event_source": event.source})
        identity_id, device_id = event.data.get("identity_id"), event.data.get("device_id")
        if not (isinstance(identity_id, str) and identity_id and isinstance(device_id, str) and device_id):
            raise ValidationFailed("invalid_device_event", "Event data needs identity_id and device_id")
        session_ids = uow.conn.execute(text(
            "select id from sessions where identity_id = :identity_id and device_id = :device_id"
            " and revoked_at is null order by id"),
            {"identity_id": identity_id, "device_id": device_id}).scalars().all()
        for session_id in session_ids:
            if revoke_session(uow, revocations, session_id, "device_revoked"):
                uow.audit("auth.session.revoked", resource_type="session", resource_id=session_id,
                          details={"reason": "device_revoked"})

    return on_device_revoked


class SessionSweeper:
    """Ends sessions past their 90 days, or unused for the idle lifetime."""

    def __init__(self, db: Database, revocations: SessionRevocations, settings: AuthSettings, service: str):
        self.db = db
        self.revocations = revocations
        self.settings = settings
        self.service = service

    def run_once(self, now: datetime) -> int:
        """Revoke up to ``SWEEP_BATCH`` ended sessions (reason ``expired``); how many were revoked."""
        idle_since = now - timedelta(seconds=self.settings.refresh_idle_ttl_s)
        with unit_of_work(self.db, RequestContext.system(self.service)) as uow:
            rows = uow.conn.execute(text(
                "select id, identity_id from sessions"
                " where revoked_at is null and (expires_at <= :now or last_seen_at <= :idle_since)"
                " order by id limit :n for update skip locked"),
                {"now": now, "idle_since": idle_since, "n": SWEEP_BATCH}).all()
            revoked = 0
            for row in rows:
                if revoke_session(uow, self.revocations, row.id, "expired"):
                    uow.emit("session.expired", {"session_id": row.id, "identity_id": row.identity_id})
                    uow.audit("auth.session.revoked", resource_type="session", resource_id=row.id,
                              details={"reason": "expired"})
                    revoked += 1
        return revoked
