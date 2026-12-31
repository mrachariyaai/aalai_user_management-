"""Completing a sign-in, whatever proved who the person is, and the guard of a person's own factors.

Every sign-in method ends in ``signed_in``: the device is touched, the session started, the
``login_events`` row and audit record written, a new device reported, and the tokens returned.
"""
from __future__ import annotations

from datetime import datetime
from typing import Callable

from fastapi import Request
from fastapi.responses import JSONResponse

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden
from aalai_common.tokens import Principal
from aalai_common.uow import UoW, unit_of_work

from .identity_client import DeviceInfo
from .responses import token_response
from .sessions import identity_kind, record_login, start_session, utc


def direct_user(ctx: RequestContext = access(AccessClass.SELF)) -> RequestContext:
    """Only the person: no agent or application, nobody acting on their behalf, and no token of theirs
    issued to an application (which would let it act as them here)."""
    p = ctx.principal
    if p.kind != "user" or p.act is not None or p.client_id is not None:
        raise Forbidden("user_required", "Only a signed-in person may do this")
    return ctx


def signed_in(request: Request, ctx: RequestContext, *, identity_id: str, amr: list[str], method: str,
              device: DeviceInfo | None, delivery: str, action: str, warn_new_device: bool,
              extra: dict | None = None, status_code: int = 200, step_up: str | None = None,
              client_id: str | None = None, on_session: Callable[[UoW, str], None] | None = None,
              not_after: datetime | None = None) -> JSONResponse:
    """A session for someone who has proved who they are by ``method``, on the device they are using.

    ``step_up`` is the second factor that completed the sign-in, if one was asked for: audited as
    ``auth.mfa.succeeded`` on the session. ``client_id`` is the application signed in to (``None``
    for AALAI's own). ``on_session`` is the caller's own record of the session, made in the
    transaction that starts it and given its id. ``not_after`` caps when the session ends.
    """
    state = request.app.state
    touched = state.identity.touch_device(identity_id, (device or DeviceInfo()).with_user_agent(ctx.user_agent))
    now, kind = utc(state.clock), identity_kind(identity_id)
    with unit_of_work(state.db, ctx) as uow:
        session_id, refresh_token = start_session(
            uow, identity_id=identity_id, device_id=touched["device_id"], amr=amr, client_id=client_id, ip=ctx.ip,
            user_agent=ctx.user_agent, now=now, settings=state.settings, not_after=not_after)
        # the audited actor
        ctx.principal = Principal(sub=identity_id, kind=kind, sid=session_id, client_id=client_id, amr=amr)
        record_login(uow, identity_id=identity_id, method=method, result="success", device_id=touched["device_id"],
                     now=now)
        if step_up is not None:
            uow.audit("auth.mfa.succeeded", resource_type="session", resource_id=session_id,
                      details={"method": step_up})
        uow.audit(action, resource_type="session", resource_id=session_id, details={"method": method})
        if on_session is not None:
            on_session(uow, session_id)
        if warn_new_device and touched["new"]:
            uow.emit("security.detected", {"kind": "new_device_login", "severity": "low", "session_id": session_id})
    extra = dict(extra or {})
    if touched["new"]:
        extra["device_token"] = touched["device_token"]  # shown once: identity keeps only its hash
    access_token = state.issuer.access_token(sub=identity_id, kind=kind, sid=session_id, client_id=client_id,
                                             amr=amr)
    return token_response(access_token=access_token, refresh_token=refresh_token, session_id=session_id,
                          expires_in=state.settings.access_token_ttl_s, delivery=delivery,
                          settings=state.settings, status_code=status_code, extra=extra)
