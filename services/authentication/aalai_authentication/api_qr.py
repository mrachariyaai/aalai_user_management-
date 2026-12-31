"""QR login: a browser shows a QR code, a signed-in person's phone approves it, and the browser's
poll gets the tokens, once (``qr.QrSessions``).

Only a person signed in for themselves (``logins.direct_user``) may inspect or answer a QR code;
they are shown which app and browser ask, and from which IP. The poll that wins an approved QR
session completes the sign-in through ``logins.signed_in``: a session for the person who approved,
with amr ``["qr"]``, on the browser that asked (a device with its user agent), for the
application the QR session named, if any, and ending no later than the session it was approved
from. An approver who has signed out (or whose session has ended) before the poll voids the
approval: the poll gets 410 ``qr_expired``.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import AalaiError
from aalai_common.uow import UoW, unit_of_work

from .browsers import browser_summary
from .identity_client import DeviceInfo
from .logins import direct_user, signed_in
from .qr import QrSession, qr_consumed, qr_expired, qr_not_pending
from .responses import NO_STORE
from .sessions import utc

router = APIRouter()

METHOD = "qr"
QR_AMR = ["qr"]
AALAI_ACCESS = "AALAI Access"  # what is shown when the browser signs in to AALAI itself


class SessionBody(BaseModel):
    client_id: str | None = None


class PayloadBody(BaseModel):
    qr_payload: str


class AnswerBody(PayloadBody):
    decision: Literal["approve", "deny"]


class PollBody(BaseModel):
    qr_session_id: str
    poll_secret: str
    refresh_delivery: Literal["body", "cookie"] = "body"


def _application(request: Request, client_id: str) -> dict:
    """The application a QR session signs in to: 400 ``invalid_client`` unless it is a known, active one."""
    client = request.app.state.identity.get_client(client_id)
    if client is None or client["kind"] != "application" or client["status"] != "active":
        raise AalaiError("invalid_client", "There is no such application to sign in to", status=400)
    return client


def _waiting(request: Request, qr_payload: str, now: datetime) -> QrSession:
    """The QR session a payload names, if it is still to be answered at ``now``.

    400 ``invalid_qr``, 410 ``qr_expired`` (marked so first), 409 ``qr_not_pending``.
    """
    state = request.app.state
    with state.db.transaction() as conn:
        found = state.qr.find(conn, qr_payload, now=now)
    if found.status == "expired":
        raise qr_expired()
    if found.status != "pending":
        raise qr_not_pending()
    return found


@router.post("/v1/auth/qr/session", status_code=201)
def create_qr_session(request: Request, body: SessionBody | None = None,
                      ctx: RequestContext = access(AccessClass.PUBLIC)):
    """A QR session for this browser: the payload to show as a QR code, and the secret to poll with."""
    state = request.app.state
    client_id = body.client_id if body else None
    if client_id is not None:
        _application(request, client_id)
    with unit_of_work(state.db, ctx) as uow:
        created = state.qr.create(uow.conn, client_id=client_id, ip=ctx.ip, user_agent=ctx.user_agent,
                                  now=utc(state.clock))
        uow.audit("auth.qr.session_created", resource_type="qr_session", resource_id=created.qr_session_id)
    return JSONResponse({"qr_session_id": created.qr_session_id, "nonce": created.nonce,
                         "poll_secret": created.poll_secret, "qr_payload": created.qr_payload,
                         "expires_in": state.settings.qr_ttl_s}, status_code=201, headers=NO_STORE)


@router.post("/v1/auth/qr/inspect")
def inspect_qr(body: PayloadBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Who asks to be signed in: the app, a summary of the browser, and its IP. Nothing is answered."""
    found = _waiting(request, body.qr_payload, utc(request.app.state.clock))
    app = _application(request, found.client_id)["name"] if found.client_id else AALAI_ACCESS
    return JSONResponse(jsonable_encoder({
        "qr_session_id": found.id, "app": app, "browser": browser_summary(found.requester_user_agent),
        "ip": found.requester_ip, "created_at": found.created_at, "expires_at": found.expires_at}), headers=NO_STORE)


@router.post("/v1/auth/qr/approve")
def answer_qr(body: AnswerBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Approve or deny the sign-in a QR code asks for, as the signed-in person."""
    state = request.app.state
    now = utc(state.clock)
    found = _waiting(request, body.qr_payload, now)
    approve = body.decision == "approve"
    with unit_of_work(state.db, ctx) as uow:
        if not state.qr.decide(uow.conn, found.id, approve=approve, approver=ctx.principal, now=now):
            raise qr_not_pending()  # a racing answer came first
        uow.audit("auth.qr.approved" if approve else "auth.qr.denied", resource_type="qr_session",
                  resource_id=found.id)
    return {"qr_session_id": found.id, "status": "approved" if approve else "denied"}


@router.post("/v1/auth/qr/poll")
def poll_qr(body: PollBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """``pending`` or ``denied``; once approved, the tokens, to this poll only.

    404 ``not_found`` alike for an unknown QR session and a wrong poll secret; 410 ``qr_expired``,
    410 ``qr_consumed``. A QR session is consumed before the sign-in is completed: if that then
    fails, the browser starts again with a new QR code, and nobody gets a second session.
    """
    state = request.app.state
    with state.db.transaction() as conn:
        polled = state.qr.poll(conn, body.qr_session_id, body.poll_secret, now=utc(state.clock))
    if polled.status in ("pending", "denied"):
        return JSONResponse({"status": polled.status}, headers=NO_STORE)
    approval = polled.approval
    if approval is None:
        raise qr_expired() if polled.status == "expired" else qr_consumed()

    def issued(uow: UoW, session_id: str) -> None:
        state.qr.issued(uow.conn, approval.qr_session_id, session_id)
        uow.audit("auth.qr.tokens_issued", resource_type="qr_session", resource_id=approval.qr_session_id)

    return signed_in(request, ctx, identity_id=approval.approved_by, amr=QR_AMR, method=METHOD,
                     device=DeviceInfo(user_agent=approval.requester_user_agent), delivery=body.refresh_delivery,
                     action="auth.login.succeeded", warn_new_device=True, client_id=approval.client_id,
                     extra={"status": "approved"}, on_session=issued, not_after=approval.approver_expires_at)
