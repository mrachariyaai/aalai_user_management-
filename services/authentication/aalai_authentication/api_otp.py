"""Signing in with a one-time code, registering, adding an identifier, and the dev inbox.

Sending a code never asks identity whether the destination has an account, so its answer is the
same either way. Only someone who has just proved control of a destination with its code learns
whether it has an account.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden, ValidationFailed
from aalai_common.ids import is_valid_id
from aalai_common.tokens import Principal
from aalai_common.uow import unit_of_work

from .identity_client import DeviceInfo
from .otp import RESEND_AFTER_S, InvalidOtp, OtpClaim, OtpLocked, normalize_destination
from .responses import NO_STORE, token_response
from .sessions import identity_kind, record_login, start_session, utc

router = APIRouter()
dev_inbox_router = APIRouter()  # mounted only with the dev inbox sender, which never runs in prod

METHOD = "otp"
OTP_AMR = ["otp"]


class SendBody(BaseModel):
    channel: Literal["mobile", "email"]
    destination: str  # normalize_destination decides what is valid: 422 invalid_identifier
    purpose: Literal["signin", "add_identifier", "recovery"]


class VerifyBody(BaseModel):
    otp_id: str
    code: str
    device: DeviceInfo | None = None
    refresh_delivery: Literal["body", "cookie"] = "body"


class RegisterBody(BaseModel):
    registration_token: str
    accept_terms: bool | None = Field(None, strict=True)  # only JSON true accepts
    device: DeviceInfo | None = None
    refresh_delivery: Literal["body", "cookie"] = "body"


class AddIdentifierBody(BaseModel):
    otp_id: str
    code: str


class InboxBody(BaseModel):  # in the body, not a query string: query strings reach access logs
    destination: str


def _direct_user(ctx: RequestContext = access(AccessClass.SELF)) -> RequestContext:
    """Only the person: no agent or application, and nobody acting on their behalf."""
    if ctx.principal.kind != "user" or ctx.principal.act is not None:
        raise Forbidden("user_required", "Only a signed-in person may do this")
    return ctx


def _verified(request: Request, ctx: RequestContext, otp_id: str, code: str, purpose: str, *,
              sign_in: bool) -> OtpClaim:
    """Use the code; a refused one is audited, and recorded as a failed sign-in when signing in."""
    state = request.app.state
    try:
        return state.otp.verify(otp_id, code, purpose)
    except (InvalidOtp, OtpLocked) as refused:
        with unit_of_work(state.db, ctx) as uow:
            # A client-chosen otp_id is recorded only if it is one: any other text could be personal.
            uow.audit("auth.otp.failed", resource_type="otp",
                      resource_id=otp_id if is_valid_id(otp_id, "otp") else None,
                      result="denied", reason=refused.code)
            if sign_in:
                record_login(uow, identity_id=None, method=METHOD, result="failure", reason=refused.code,
                             now=utc(state.clock))
            if isinstance(refused, OtpLocked) and refused.locked_now:
                uow.emit("security.detected", {"kind": "otp_lockout", "severity": "medium"})
        raise


def _signed_in(request: Request, ctx: RequestContext, *, identity_id: str, amr: list[str],
               device: DeviceInfo | None, delivery: str, action: str, warn_new_device: bool,
               extra: dict | None = None, status_code: int = 200) -> JSONResponse:
    """A session for someone who has proved who they are, on the device they are using."""
    state = request.app.state
    touched = state.identity.touch_device(identity_id, (device or DeviceInfo()).with_user_agent(ctx.user_agent))
    now, kind = utc(state.clock), identity_kind(identity_id)
    with unit_of_work(state.db, ctx) as uow:
        session_id, refresh_token = start_session(
            uow, identity_id=identity_id, device_id=touched["device_id"], amr=amr, client_id=None, ip=ctx.ip,
            user_agent=ctx.user_agent, now=now, settings=state.settings)
        ctx.principal = Principal(sub=identity_id, kind=kind, sid=session_id, amr=amr)  # the audited actor
        record_login(uow, identity_id=identity_id, method=METHOD, result="success", device_id=touched["device_id"],
                     now=now)
        uow.audit(action, resource_type="session", resource_id=session_id, details={"method": METHOD})
        if warn_new_device and touched["new"]:
            uow.emit("security.detected", {"kind": "new_device_login", "severity": "low", "session_id": session_id})
    extra = dict(extra or {})
    if touched["new"]:
        extra["device_token"] = touched["device_token"]  # shown once: identity keeps only its hash
    access_token = state.issuer.access_token(sub=identity_id, kind=kind, sid=session_id, amr=amr)
    return token_response(access_token=access_token, refresh_token=refresh_token, session_id=session_id,
                          expires_in=state.settings.access_token_ttl_s, delivery=delivery,
                          settings=state.settings, status_code=status_code, extra=extra)


@router.post("/v1/auth/otp/send", status_code=202)
def send_otp(body: SendBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """The same answer whether or not the destination has an account: identity is never asked."""
    state = request.app.state
    destination = normalize_destination(body.channel, body.destination)
    otp_id, code = state.otp.issue(body.channel, destination, body.purpose, ip=ctx.ip)
    state.otp_sender.send(body.channel, destination, code, body.purpose)
    with unit_of_work(state.db, ctx) as uow:
        uow.audit("auth.otp.sent", resource_type="otp", resource_id=otp_id,
                  details={"channel": body.channel, "purpose": body.purpose})
    return {"otp_id": otp_id, "expires_in": state.settings.otp_ttl_s, "resend_after": RESEND_AFTER_S}


@router.post("/v1/auth/otp/verify")
def verify_otp(body: VerifyBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Sign in with a code sent for ``signin``; a destination with no account gets a registration token."""
    state = request.app.state
    claim = _verified(request, ctx, body.otp_id, body.code, "signin", sign_in=True)
    held = state.identity.lookup(claim.channel, claim.destination)
    if held is None:
        token = state.registration_tokens.issue(claim)
        with unit_of_work(state.db, ctx) as uow:
            record_login(uow, identity_id=None, method=METHOD, result="registration_required", now=utc(state.clock))
        return JSONResponse({"status": "registration_required", "registration_token": token}, headers=NO_STORE)
    if held["status"] != "active":  # they proved control of the identifier, so its state may be told
        with unit_of_work(state.db, ctx) as uow:
            record_login(uow, identity_id=held["identity_id"], method=METHOD, result="failure",
                         reason="account_unavailable", now=utc(state.clock))
            uow.audit("auth.login.failed", resource_type="otp", resource_id=body.otp_id, result="denied",
                      reason="account_unavailable", details={"method": METHOD})
        raise Forbidden("account_unavailable", "This account cannot sign in")
    # The second-factor step (Plan 2 Task 10) goes here: an identity with one answers before any session.
    return _signed_in(request, ctx, identity_id=held["identity_id"], amr=OTP_AMR, device=body.device,
                      delivery=body.refresh_delivery, action="auth.login.succeeded", warn_new_device=True)


@router.post("/v1/users/register", status_code=201)
def register(body: RegisterBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Create the person's identity with the identifier their registration token proves, and sign in."""
    if body.accept_terms is not True:
        raise ValidationFailed("terms_not_accepted", "The AALAI terms must be accepted to register")
    state = request.app.state
    claim = state.registration_tokens.redeem(body.registration_token)
    # A taken identifier (registered meanwhile) is identity's 409 identifier_taken; the token stays spent.
    created = state.identity.create_identity("user", {"type": claim.channel, "value": claim.destination})
    return _signed_in(request, ctx, identity_id=created["id"], amr=OTP_AMR, device=body.device,
                      delivery=body.refresh_delivery, action="auth.user.registered", warn_new_device=False,
                      extra={"aalai_id": created["id"], "did": created["did"]}, status_code=201)


@router.post("/v1/auth/identifiers", status_code=201)
def add_identifier(body: AddIdentifierBody, request: Request, ctx: RequestContext = Depends(_direct_user)):
    """Add the mobile number or email address a code sent for ``add_identifier`` proves."""
    state = request.app.state
    claim = _verified(request, ctx, body.otp_id, body.code, "add_identifier", sign_in=False)
    added = state.identity.add_identifier(ctx.principal.sub, claim.channel, claim.destination)
    with unit_of_work(state.db, ctx) as uow:
        uow.audit("auth.identifier.added", resource_type="identifier", resource_id=added["credential_id"],
                  details={"type": claim.channel})
    return added


@dev_inbox_router.post("/v1/auth/dev/inbox")
def dev_inbox(body: InboxBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Development only: the codes sent to a destination in the last hour, newest first.

    A destination with an ``@`` is an email address, anything else a mobile number.
    """
    channel = "email" if "@" in body.destination else "mobile"
    destination = normalize_destination(channel, body.destination)
    return JSONResponse({"codes": request.app.state.otp_sender.read(channel, destination)}, headers=NO_STORE)
