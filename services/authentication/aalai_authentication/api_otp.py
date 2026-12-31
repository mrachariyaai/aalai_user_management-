"""Signing in with a one-time code, registering, adding and removing an identifier, and the dev inbox.

Sending a code never asks identity whether the destination has an account, so its answer is the
same either way. Only someone who has just proved control of a destination with its code learns
whether it has an account. A code for ``recovery`` is sent with the MFA token of a sign-in that
asked for a second factor, or with the recovery-only MFA token of one that did not, and is bound
to it (``api_recovery``).

The answer of ``POST /v1/auth/otp/verify`` for an account:

- with a TOTP in use: ``{"status": "mfa_required", "mfa_token", "methods": ["totp", "recovery_code"]}``,
  and no session (``api_mfa.mfa_step``);
- holding a second factor but no TOTP (a passkey): the session's tokens, from one factor, and beside
  them ``"mfa_token"`` and ``"methods": ["recovery"]``, an MFA token that only recovers the account
  through a second channel (``api_mfa.recovery_only_token``);
- with no second factor: the session's tokens alone, as ever.
"""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, model_validator

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden, ValidationFailed
from aalai_common.ids import is_valid_id
from aalai_common.uow import unit_of_work

from .api_mfa import mfa_step, recovery_only_token
from .api_recovery import recovery_purpose
from .factors import guard_factor_setup
from .identity_client import DeviceInfo
from .logins import direct_user, signed_in
from .otp import FLOOD_ALARM, RESEND_AFTER_S, InvalidOtp, OtpClaim, OtpLocked, SendLimited, normalize_destination
from .responses import NO_STORE
from .sessions import record_login, utc

router = APIRouter()
dev_inbox_router = APIRouter()  # mounted only with the dev inbox sender, which never runs in prod

METHOD = "otp"
OTP_AMR = ["otp"]


class SendBody(BaseModel):
    channel: Literal["mobile", "email"]
    destination: str  # normalize_destination decides what is valid: 422 invalid_identifier
    purpose: Literal["signin", "add_identifier", "recovery"]
    mfa_token: str | None = None  # for recovery, and only for it: the sign-in step whose account it recovers

    @model_validator(mode="after")
    def _token_for_recovery(self) -> "SendBody":
        if (self.purpose == "recovery") != (self.mfa_token is not None):
            raise ValueError("an mfa_token is sent for purpose recovery, and only for it")
        return self


class VerifyBody(BaseModel):
    otp_id: str
    code: str
    device: DeviceInfo | None = None
    refresh_delivery: Literal["body", "cookie"] = "body"


class RegisterBody(BaseModel):
    registration_token: str
    accept_terms: Any = None  # taken as sent: anything but JSON true is 422 terms_not_accepted
    device: DeviceInfo | None = None
    refresh_delivery: Literal["body", "cookie"] = "body"


class AddIdentifierBody(BaseModel):
    otp_id: str
    code: str


class InboxBody(BaseModel):  # in the body, not a query string: query strings reach access logs
    destination: str


def _verified(request: Request, ctx: RequestContext, otp_id: str, code: str, purpose: str, *,
              sign_in: bool) -> OtpClaim:
    """Use the code; a refused one is audited, and recorded as a failed sign-in when signing in."""
    state = request.app.state
    try:
        return state.otp.verify(otp_id, code, purpose, ip=ctx.ip)
    except (InvalidOtp, OtpLocked) as refused:
        with unit_of_work(state.db, ctx) as uow:
            # A client-chosen otp_id is recorded only if it is one: any other text could be personal.
            uow.audit("auth.otp.failed", resource_type="otp",
                      resource_id=otp_id if is_valid_id(otp_id, "otp") else None,
                      result="denied", reason=refused.code)
            if sign_in:
                record_login(uow, identity_id=None, method=METHOD, result="failure", reason=refused.code,
                             now=utc(state.clock))
            if refused.alarm:
                uow.emit("security.detected", {"kind": "otp_lockout", "severity": "medium"})
        raise


@router.post("/v1/auth/otp/send", status_code=202)
def send_otp(body: SendBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """The same answer whether or not the destination has an account: identity is never asked.

    A code for ``recovery`` needs a live MFA token (401 ``recovery_failed`` otherwise) and works only
    with it. It is sent to whichever destination is named, alike: only another verified identifier
    of the token's account than its first factor recovers the account with it.

    Limits (``otp.OtpLimits``) are 429 ``rate_limited``, alike for every limit and every destination;
    the destination's cap for every IP together raises ``security.detected`` ``otp_flood`` (high).
    """
    state = request.app.state
    destination = normalize_destination(body.channel, body.destination)
    purpose = recovery_purpose(request, ctx, body.mfa_token) if body.purpose == "recovery" else body.purpose
    try:
        otp_id, code = state.otp.issue(body.channel, destination, purpose, ip=ctx.ip)
    except SendLimited as refused:
        if refused.alarm:  # names nobody, as the destination is personal
            with unit_of_work(state.db, ctx) as uow:
                uow.emit("security.detected", dict(FLOOD_ALARM))
        raise
    state.otp_sender.send(body.channel, destination, code, body.purpose)
    with unit_of_work(state.db, ctx) as uow:
        uow.audit("auth.otp.sent", resource_type="otp", resource_id=otp_id,
                  details={"channel": body.channel, "purpose": body.purpose})
    return {"otp_id": otp_id, "expires_in": state.settings.otp_ttl_s, "resend_after": RESEND_AFTER_S}


@router.post("/v1/auth/otp/verify")
def verify_otp(body: VerifyBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Sign in with a code sent for ``signin``; a destination with no account gets a registration token.

    An account with a TOTP in use gets ``mfa_required`` and an MFA token instead of a session; one
    holding a passkey but no TOTP gets its session and a recovery-only MFA token beside it.
    """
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
    # Someone with a TOTP in use is asked for it (or a recovery code) before any session.
    first_factor = state.otp.index(claim.channel, claim.destination)
    asked = mfa_step(request, ctx, identity_id=held["identity_id"], method=METHOD, amr=OTP_AMR, device=body.device,
                     delivery=body.refresh_delivery, first_factor=first_factor)
    if asked is not None:
        return asked
    recovery = recovery_only_token(request, identity_id=held["identity_id"], method=METHOD, amr=OTP_AMR,
                                   device=body.device, delivery=body.refresh_delivery, first_factor=first_factor)
    return signed_in(request, ctx, identity_id=held["identity_id"], amr=OTP_AMR, method=METHOD, device=body.device,
                     delivery=body.refresh_delivery, action="auth.login.succeeded", warn_new_device=True,
                     extra=recovery)


@router.post("/v1/users/register", status_code=201)
def register(body: RegisterBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Create the person's identity with the identifier their registration token proves, and sign in."""
    if body.accept_terms is not True:
        raise ValidationFailed("terms_not_accepted", "The AALAI terms must be accepted to register")
    state = request.app.state
    claim = state.registration_tokens.redeem(body.registration_token)
    # A taken identifier (registered meanwhile) is identity's 409 identifier_taken; the token stays spent.
    created = state.identity.create_identity("user", {"type": claim.channel, "value": claim.destination})
    return signed_in(request, ctx, identity_id=created["id"], amr=OTP_AMR, method=METHOD, device=body.device,
                     delivery=body.refresh_delivery, action="auth.user.registered", warn_new_device=False,
                     extra={"aalai_id": created["id"], "did": created["did"]}, status_code=201)


@router.post("/v1/auth/identifiers", status_code=201)
def add_identifier(body: AddIdentifierBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Add the mobile number or email address a code sent for ``add_identifier`` proves.

    Each identifier signs in and recovers the account, so adding one is a factor change
    (``factors.guard_factor_setup``): a session of the last 600 s that is not a QR sign-in's, and MFA
    (or recovery) once a second factor is held. A refused session spends no code. The check is a
    transaction of its own: identity adds the identifier, after it.
    """
    state = request.app.state
    with state.db.transaction() as conn:
        guard_factor_setup(conn, ctx.principal, now=utc(state.clock), max_age_s=state.settings.factor_setup_max_age_s)
    claim = _verified(request, ctx, body.otp_id, body.code, "add_identifier", sign_in=False)
    added = state.identity.add_identifier(ctx.principal.sub, claim.channel, claim.destination)
    with unit_of_work(state.db, ctx) as uow:
        uow.audit("auth.identifier.added", resource_type="identifier", resource_id=added["credential_id"],
                  details={"type": claim.channel})
    return added


@router.delete("/v1/auth/identifiers/{identifier_id}", status_code=204)
def remove_identifier(identifier_id: str, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Remove one of the person's mobile numbers or email addresses (an ``id`` that ``GET /v1/identity/me``
    lists): 204. 404 if it is not one of theirs; 409 ``last_identifier`` for their last one.

    Each identifier signs in and recovers the account, so removing one is a factor change, guarded as
    adding one is (``factors.guard_factor_setup``): otherwise a stolen fresh token could add the thief's
    identifier and remove the person's own, and a session from one factor could end the second-channel
    recovery of a person holding a second factor. The check is a transaction of its own: identity
    removes the identifier, after it.
    """
    state = request.app.state
    with state.db.transaction() as conn:
        guard_factor_setup(conn, ctx.principal, now=utc(state.clock), max_age_s=state.settings.factor_setup_max_age_s)
    removed = state.identity.remove_identifier(ctx.principal.sub, identifier_id)
    with unit_of_work(state.db, ctx) as uow:
        uow.audit("auth.identifier.removed", resource_type="identifier", resource_id=identifier_id,
                  details={"type": removed["type"]})


@dev_inbox_router.post("/v1/auth/dev/inbox")
def dev_inbox(body: InboxBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Development only: the codes sent to a destination in the last hour, newest first.

    A destination with an ``@`` is an email address, anything else a mobile number.
    """
    channel = "email" if "@" in body.destination else "mobile"
    destination = normalize_destination(channel, body.destination)
    return JSONResponse({"codes": request.app.state.otp_sender.read(channel, destination)}, headers=NO_STORE)
