"""Account recovery: ``POST /v1/auth/recovery/verify``, through a second channel or with a recovery code.

The code for a second channel is sent by ``POST /v1/auth/otp/send`` with purpose ``recovery`` and
the MFA token of the first (``recovery_purpose``, which ``api_otp`` asks), the token of a sign-in
that asked for a TOTP or the recovery-only one of a passkey holder's sign-in by a code. A recovery signs in with
amr ``["recovery"]`` and, in that session's own transaction, spends the recovery code or ends the
MFA token and signs every other session of the identity out (reason ``account_recovery``): if they
cannot be signed out, nothing is done. ``security.detected`` ``account_recovered`` (high) is
raised. No second factor is asked for: recovery is for a lost one. What it checks, and its limits: ``recovery``.
"""
from __future__ import annotations

from typing import Callable, Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.uow import UoW, unit_of_work

from .identity_client import DeviceInfo
from .logins import signed_in
from .mfa import MfaChallenge, MfaRefused
from .otp import InvalidOtp, OtpLocked, normalize_destination
from .recovery import (NOBODY, OTP_ALARM, RECOVERED, RecoveryRefused, bound_purpose, recoverable, second_channel,
                       sign_out_everywhere)
from .sessions import record_login, utc

router = APIRouter()

RECOVERY_AMR = ["recovery"]
BY_CODE, BY_CHANNEL = "recovery_code", "second_channel"  # how it was done: the method recorded
MAX_CODE_LENGTH = 64  # far above a real code, typed with spaces


class IdentifierBody(BaseModel):
    type: Literal["mobile", "email"]
    value: str  # normalize_destination decides what is valid: 422 invalid_identifier


class RecoveryBody(BaseModel):
    """Either ``mfa_token``, ``otp_id`` and ``code``, or ``identifier`` and ``recovery_code``."""

    mfa_token: str | None = None
    otp_id: str | None = None
    code: str | None = Field(None, max_length=MAX_CODE_LENGTH)
    identifier: IdentifierBody | None = None
    recovery_code: str | None = Field(None, max_length=MAX_CODE_LENGTH)
    device: DeviceInfo | None = None  # through a second channel, if given, the device its sign-in began on
    refresh_delivery: Literal["body", "cookie"] | None = None  # by default body, or as that sign-in asked

    @model_validator(mode="after")
    def _one_way(self) -> "RecoveryBody":
        by_channel = [self.mfa_token, self.otp_id, self.code]
        by_code = [self.identifier, self.recovery_code]
        if all(v is not None for v in by_channel) and all(v is None for v in by_code):
            return self
        if all(v is not None for v in by_code) and all(v is None for v in by_channel):
            return self
        raise ValueError("send mfa_token, otp_id and code, or identifier and recovery_code")


def _refused(request: Request, ctx: RequestContext, refused: RecoveryRefused, method: str) -> None:
    """Record a refusal as nobody's, saying only how recovery was tried; raise the alarms it raises."""
    state = request.app.state
    ctx.principal = None  # even when refused after the session began: it was rolled back
    with unit_of_work(state.db, ctx) as uow:
        record_login(uow, identity_id=None, method=method, result="failure", reason=refused.code,
                     now=utc(state.clock))
        uow.audit("auth.recovery.failed", result="denied", reason=refused.code, details={"method": method})
        for alarm in refused.alarms:
            uow.emit("security.detected", dict(alarm))


def _first_channel(request: Request, ctx: RequestContext, mfa_token: str) -> MfaChallenge:
    """The sign-in step ``mfa_token`` stands for, within the limits of its first factor from this IP.

    Its attempts are not counted: the code sent for recovery is the one tried.
    """
    state = request.app.state
    try:
        challenge = state.mfa.live(mfa_token)
    except MfaRefused:
        challenge = None
    state.recovery_limits.check(challenge.first_factor if challenge else None, ctx.ip)
    if challenge is None:
        raise state.recovery_limits.failed(None, ctx.ip)
    return challenge


def recovery_purpose(request: Request, ctx: RequestContext, mfa_token: str) -> str:
    """The purpose a code for recovery is sent under with ``mfa_token``: bound to its sign-in step.

    401 ``recovery_failed`` if the step has ended; 429 ``recovery_locked`` while this IP is locked out.
    """
    try:
        return bound_purpose(_first_channel(request, ctx, mfa_token))
    except RecoveryRefused as refused:
        _refused(request, ctx, refused, BY_CHANNEL)
        raise


def _recovered(request: Request, ctx: RequestContext, *, identity_id: str, method: str, device: DeviceInfo | None,
               delivery: str, spend: Callable[[UoW], None]) -> JSONResponse:
    """Sign in by recovery. In the new session's transaction: ``spend`` what proved it (raising if a racing
    request did first), sign every other session of the identity out, and raise the alarm."""
    state = request.app.state

    def on_session(uow: UoW, session_id: str) -> None:
        spend(uow)
        sign_out_everywhere(uow, state.revocations, identity_id, keep=session_id)
        uow.emit("security.detected", dict(RECOVERED))  # names nobody: the audit record says whose

    return signed_in(request, ctx, identity_id=identity_id, amr=RECOVERY_AMR, method=method, device=device,
                     delivery=delivery, action="auth.recovery.succeeded", warn_new_device=True,
                     on_session=on_session)


def _by_recovery_code(request: Request, ctx: RequestContext, body: RecoveryBody) -> JSONResponse:
    state = request.app.state
    limits = state.recovery_limits
    channel = body.identifier.type
    value = normalize_destination(channel, body.identifier.value)
    index = state.otp.index(channel, value)
    limits.check(index, ctx.ip)
    identity_id = recoverable(state.identity.lookup(channel, value))
    with state.db.transaction() as conn:
        # Compared for nobody too, so neither the time nor the answer says whether there is an account.
        right = state.recovery_codes.holds(conn, identity_id or NOBODY, body.recovery_code)
    if identity_id is None or not right:
        raise limits.failed(index, ctx.ip)
    now = utc(state.clock)

    def spend(uow: UoW) -> None:
        if not state.recovery_codes.use(uow.conn, identity_id, body.recovery_code, now=now):
            raise limits.failed(index, ctx.ip)  # a racing request spent it first

    return _recovered(request, ctx, identity_id=identity_id, method=BY_CODE, device=body.device,
                      delivery=body.refresh_delivery or "body", spend=spend)


def _by_second_channel(request: Request, ctx: RequestContext, body: RecoveryBody) -> JSONResponse:
    state = request.app.state
    limits = state.recovery_limits
    challenge = _first_channel(request, ctx, body.mfa_token)
    index = challenge.first_factor
    if body.device is not None and body.device != challenge.device:  # someone else's copy, or a confused client
        raise limits.failed(index, ctx.ip)
    try:
        claim = state.otp.verify(body.otp_id, body.code, bound_purpose(challenge), ip=ctx.ip)
    except (InvalidOtp, OtpLocked) as refused:
        raise limits.failed(index, ctx.ip, alarms=[OTP_ALARM] if refused.alarm else []) from None
    held = state.identity.lookup(claim.channel, claim.destination)
    if not second_channel(challenge, state.otp.index(claim.channel, claim.destination), held):
        raise limits.failed(index, ctx.ip)  # the first channel again, or not the account's own

    def spend(uow: UoW) -> None:
        try:
            state.mfa.complete(challenge)
        except MfaRefused:
            raise limits.failed(index, ctx.ip) from None  # a racing request ended the step first

    return _recovered(request, ctx, identity_id=challenge.identity_id, method=BY_CHANNEL, device=challenge.device,
                      delivery=body.refresh_delivery or challenge.delivery, spend=spend)


@router.post("/v1/auth/recovery/verify")
def verify_recovery(body: RecoveryBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Recover the account: a session with amr ``["recovery"]``, every other session of it signed out.

    Any failure is 401 ``recovery_failed``, alike; 429 ``recovery_locked`` after too many.
    """
    method = BY_CODE if body.recovery_code is not None else BY_CHANNEL
    try:
        if method == BY_CODE:
            return _by_recovery_code(request, ctx, body)
        return _by_second_channel(request, ctx, body)
    except RecoveryRefused as refused:
        _refused(request, ctx, refused, method)
        raise
    except Exception:
        ctx.principal = None  # nobody was recovered: the request's own record names nobody
        raise
