"""Refreshing tokens, signing out, and a person's own sessions.

Listing and ending a person's sessions is for the person alone (``logins.direct_user``): an
application holding a token of theirs may only sign itself out (``logout`` opts in to application
tokens).
"""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.engine import Connection

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import NotFound, Unauthorized
from aalai_common.uow import unit_of_work

from .logins import direct_user
from .responses import REFRESH_COOKIE, clear_refresh_cookie, token_response
from .sessions import refresh, revoke_session, utc

router = APIRouter()


class RefreshBody(BaseModel):
    refresh_token: str | None = None


class RevokeAllBody(BaseModel):
    except_current: bool = True


def _live_session_of(conn: Connection, session_id: str, identity_id: str) -> bool:
    return conn.execute(text(
        "select 1 from sessions where id = :id and identity_id = :identity_id and revoked_at is null"),
        {"id": session_id, "identity_id": identity_id}).first() is not None


@router.post("/v1/auth/token")
def refresh_tokens(request: Request, body: RefreshBody | None = None,
                   ctx: RequestContext = access(AccessClass.PUBLIC)):
    """The refresh token in the body, or the ``aalai_rt`` cookie; the next one goes back the same way."""
    state = request.app.state
    token, delivery = (body.refresh_token if body else None), "body"
    if not token:
        token, delivery = request.cookies.get(REFRESH_COOKIE), "cookie"
    if not token:
        raise Unauthorized("invalid_refresh_token", "The refresh token is not valid; sign in again")
    rotation = refresh(state.db, ctx, state.revocations, token, client_id=None, now=utc(state.clock),
                       settings=state.settings)
    access_token = state.issuer.access_token(sub=rotation.identity_id, kind=rotation.kind,
                                             sid=rotation.session_id, client_id=rotation.client_id,
                                             amr=rotation.amr)
    return token_response(access_token=access_token, refresh_token=rotation.refresh_token,
                          session_id=rotation.session_id, expires_in=state.settings.access_token_ttl_s,
                          delivery=delivery, settings=state.settings)


@router.post("/v1/auth/logout", status_code=204)
def logout(request: Request, ctx: RequestContext = access(AccessClass.SELF, application_tokens=True)):
    state, sid = request.app.state, ctx.principal.sid
    with unit_of_work(state.db, ctx) as uow:
        if sid and _live_session_of(uow.conn, sid, ctx.principal.sub) \
                and revoke_session(uow, state.revocations, sid, "logout"):
            uow.audit("auth.logout", resource_type="session", resource_id=sid)
    response = Response(status_code=204)
    clear_refresh_cookie(response, state.settings)
    return response


@router.get("/v1/auth/sessions")
def my_sessions(request: Request, ctx: RequestContext = Depends(direct_user)):
    """The person's sessions that can still be used; ``current`` is the one this token belongs to."""
    state = request.app.state
    now = utc(state.clock)
    with state.db.transaction() as conn:
        rows = conn.execute(text(
            "select id, device_id, client_id, amr, ip, user_agent, created_at, last_seen_at, expires_at"
            " from sessions where identity_id = :identity_id and revoked_at is null"
            " and expires_at > :now and last_seen_at > :idle_since order by created_at, id"),
            {"identity_id": ctx.principal.sub, "now": now,
             "idle_since": now - timedelta(seconds=state.settings.refresh_idle_ttl_s)}).mappings().all()
    return [{**row, "current": row["id"] == ctx.principal.sid} for row in rows]


@router.delete("/v1/auth/sessions/{session_id}", status_code=204)
def revoke_my_session(session_id: str, request: Request, ctx: RequestContext = Depends(direct_user)):
    state = request.app.state
    with unit_of_work(state.db, ctx) as uow:
        if not (_live_session_of(uow.conn, session_id, ctx.principal.sub)
                and revoke_session(uow, state.revocations, session_id, "user_revoked")):
            raise NotFound()  # someone else's session is as unknown as a missing one
        uow.audit("auth.session.revoked", resource_type="session", resource_id=session_id,
                  details={"reason": "user_revoked"})
    response = Response(status_code=204)
    if session_id == ctx.principal.sid:  # this browser's refresh cookie no longer works
        clear_refresh_cookie(response, state.settings)
    return response


@router.post("/v1/auth/sessions:revoke-all")
def revoke_my_sessions(request: Request, body: RevokeAllBody | None = None,
                       ctx: RequestContext = Depends(direct_user)):
    """Sign out every session of the person; by default all but the current one."""
    state, current = request.app.state, ctx.principal.sid
    except_current = body.except_current if body else True
    revoked, current_revoked = 0, False
    with unit_of_work(state.db, ctx) as uow:
        session_ids = uow.conn.execute(text(
            "select id from sessions where identity_id = :identity_id and revoked_at is null order by id"),
            {"identity_id": ctx.principal.sub}).scalars().all()
        for session_id in session_ids:
            if except_current and session_id == current:
                continue
            if revoke_session(uow, state.revocations, session_id, "user_revoked"):
                uow.audit("auth.session.revoked", resource_type="session", resource_id=session_id,
                          details={"reason": "user_revoked"})
                revoked += 1
                current_revoked = current_revoked or session_id == current
    response = JSONResponse({"revoked": revoked})
    if current_revoked:  # this browser's refresh cookie no longer works
        clear_refresh_cookie(response, state.settings)
    return response
