"""Enrolling TOTP, recovery codes, and the MFA step that completes a sign-in by a code.

A sign-in by a code for someone with a TOTP in use answers ``mfa_required`` and an MFA token
instead of a session (``mfa_step``): ``{"status": "mfa_required", "mfa_token", "methods": ["totp",
"recovery_code"]}``. ``POST /v1/auth/mfa/verify`` takes that token with a TOTP code or a recovery
code, and makes the session for the device of the request that began the sign-in, in the refresh
delivery it asked for unless this request asks for its own. Too many wrong codes for one person
lock it for them: 429 ``mfa_locked`` (``mfa.MfaChallenges``).

For someone who holds a second factor but no TOTP (a passkey), a sign-in by a code gets its session,
from one factor, and beside its tokens an MFA token for recovery only (``recovery_only_token``):
``"mfa_token"`` and ``"methods": ["recovery"]``. It recovers the account through a second channel
(``api_recovery``), as any MFA token does, and is refused here (``invalid_mfa_token``). Without it, a
person who lost the phone that held their only passkey could neither manage factors nor recover.

Who may enrol, confirm or regenerate is decided by ``factors.guard_factor_setup``: recovery codes
also by the session that added the person's first second factor, while it is new.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.engine import Connection

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden
from aalai_common.uow import unit_of_work

from .factors import first_second_factor_session, guard_factor_setup, holds_second_factor
from .identity_client import DeviceInfo
from .logins import direct_user, signed_in
from .mfa import MFA_METHODS, RECOVERY_ONLY, MfaRefused, end_codes_of_other_sessions
from .responses import NO_STORE
from .sessions import record_login, utc
from .totp import totp_enabled, totp_status

router = APIRouter()

MAX_CODE_LENGTH = 64  # far above a real code, typed with spaces


class CodeBody(BaseModel):
    code: str = Field(max_length=MAX_CODE_LENGTH)


class MfaVerifyBody(BaseModel):
    mfa_token: str
    method: Literal["totp", "recovery_code"]
    code: str = Field(max_length=MAX_CODE_LENGTH)
    device: DeviceInfo | None = None  # if given, it must be the device the sign-in began on
    refresh_delivery: Literal["body", "cookie"] | None = None  # by default, as the sign-in's request asked


def mfa_step(request: Request, ctx: RequestContext, *, identity_id: str, method: str, amr: list[str],
             device: DeviceInfo | None, delivery: str, first_factor: str | None = None) -> JSONResponse | None:
    """Ask a sign-in by ``method`` for a second factor if the person has a TOTP in use: the answer, or ``None``.

    ``first_factor`` is the blind index of the destination the first factor proved, if it proved one.
    """
    state = request.app.state
    with unit_of_work(state.db, ctx) as uow:
        if not totp_enabled(uow.conn, identity_id):
            return None
        token = state.mfa.issue(identity_id=identity_id, method=method, amr=amr, device=device, delivery=delivery,
                                first_factor=first_factor)
        record_login(uow, identity_id=identity_id, method=method, result="mfa_required", now=utc(state.clock))
    return JSONResponse({"status": "mfa_required", "mfa_token": token, "methods": list(MFA_METHODS)},
                        headers=NO_STORE)


def recovery_only_token(request: Request, *, identity_id: str, method: str, amr: list[str],
                        device: DeviceInfo | None, delivery: str, first_factor: str | None) -> dict:
    """For a sign-in by ``method`` that ``mfa_step`` let through: the fields beside its tokens.

    ``{"mfa_token", "methods": ["recovery"]}`` if the person holds a second factor (a passkey, since no
    TOTP is in use): an MFA token that only recovers the account through a second channel, as long-lived
    and single-use as any. ``{}`` for everyone else, whose answer is as it always was.
    """
    state = request.app.state
    with state.db.transaction() as conn:
        if not holds_second_factor(conn, identity_id):
            return {}
    token = state.mfa.issue(identity_id=identity_id, method=method, amr=amr, device=device, delivery=delivery,
                            first_factor=first_factor, methods=RECOVERY_ONLY)
    return {"mfa_token": token, "methods": list(RECOVERY_ONLY)}


@router.post("/v1/auth/totp/enroll", status_code=201)
def enroll_totp(request: Request, ctx: RequestContext = Depends(direct_user)):
    """A new TOTP, in use once one of its codes confirms it. Its secret is shown here only."""
    state = request.app.state
    now = utc(state.clock)
    with unit_of_work(state.db, ctx) as uow:
        guard_factor_setup(uow.conn, ctx.principal, now=now, max_age_s=state.settings.factor_setup_max_age_s)
        enrolment = state.totp.enroll(uow.conn, ctx.principal.sub, now=now)
        uow.audit("auth.totp.enrolled", resource_type="authenticator", resource_id=enrolment.authenticator_id)
    return JSONResponse({"authenticator_id": enrolment.authenticator_id, "secret": enrolment.secret,
                         "otpauth_uri": enrolment.otpauth_uri}, status_code=201, headers=NO_STORE)


@router.post("/v1/auth/totp/confirm")
def confirm_totp(body: CodeBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Put the enrolled TOTP in use with one of its codes, in place of the one in use: its status.

    If it is the person's first second factor, the recovery codes another session made end with it.
    """
    state = request.app.state
    now = utc(state.clock)
    with unit_of_work(state.db, ctx) as uow:
        guard_factor_setup(uow.conn, ctx.principal, now=now, max_age_s=state.settings.factor_setup_max_age_s)
        first = not holds_second_factor(uow.conn, ctx.principal.sub)  # as the guard's lock keeps it
        authenticator_id = state.totp.confirm(uow.conn, ctx.principal.sub, body.code, now=now,
                                              session_id=first_second_factor_session(ctx.principal, first))
        uow.audit("auth.totp.confirmed", resource_type="authenticator", resource_id=authenticator_id)
        if first:
            end_codes_of_other_sessions(uow, ctx.principal, now=now)
        return totp_status(uow.conn, ctx.principal.sub)


@router.post("/v1/auth/recovery-codes", status_code=201)
def generate_recovery_codes(request: Request, ctx: RequestContext = Depends(direct_user)):
    """Ten new recovery codes, shown here only, in place of the codes left.

    Once a second factor is held, by a multi-factor or recovery session, or by the session that added
    the first second factor while it is new: the person's own setup, a first passkey and then its codes.
    """
    state = request.app.state
    now = utc(state.clock)
    with unit_of_work(state.db, ctx) as uow:
        guard_factor_setup(uow.conn, ctx.principal, now=now, max_age_s=state.settings.factor_setup_max_age_s,
                           setup_session=True)
        first_id, codes = state.recovery_codes.generate(uow.conn, ctx.principal.sub, session_id=ctx.principal.sid,
                                                        now=now)
        uow.audit("auth.recovery_codes.generated", resource_type="authenticator", resource_id=first_id,
                  details={"count": len(codes)})
    return JSONResponse({"codes": codes}, status_code=201, headers=NO_STORE)


def _second_factor(request: Request, conn: Connection, identity_id: str, method: str, code: str,
                   now: datetime) -> bool:
    """Spend ``code`` as the person's second factor by ``method``: ``False`` if it is not one."""
    state = request.app.state
    if method == "totp":
        return state.totp.verify(conn, identity_id, code, now=now)
    return state.recovery_codes.use(conn, identity_id, code, now=now)


def _refused(request: Request, ctx: RequestContext, refused: MfaRefused, method: str) -> None:
    state, challenge = request.app.state, refused.challenge
    with unit_of_work(state.db, ctx) as uow:
        record_login(uow, identity_id=challenge.identity_id if challenge else None, method=method,
                     result="failure", reason=refused.code, now=utc(state.clock))
        uow.audit("auth.mfa.failed", resource_type="mfa_challenge",
                  resource_id=challenge.challenge_id if challenge else None, result="denied", reason=refused.code,
                  details={"method": method})
        if refused.alarm:  # names nobody: the login event says whose
            uow.emit("security.detected", {"kind": "mfa_lockout", "severity": "high"})


@router.post("/v1/auth/mfa/verify")
def verify_mfa(body: MfaVerifyBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Complete a sign-in that asked for a second factor, with a TOTP code or a recovery code.

    A recovery-only MFA token completes none: 400 ``invalid_mfa_token``, and no attempt is counted.
    """
    state = request.app.state
    now = utc(state.clock)
    try:
        challenge = state.mfa.attempt(body.mfa_token, device=body.device, method=body.method)
        with unit_of_work(state.db, ctx) as uow:
            if not _second_factor(request, uow.conn, challenge.identity_id, body.method, body.code, now):
                raise state.mfa.failed(challenge)
            state.mfa.complete(challenge)  # lost to a racing request: rolled back, this code unspent
    except MfaRefused as refused:
        _refused(request, ctx, refused, body.method)
        raise
    held = state.identity.get_identity(challenge.identity_id)
    if held is None or held["status"] != "active":  # they proved who they are, so its state may be told
        with unit_of_work(state.db, ctx) as uow:
            record_login(uow, identity_id=challenge.identity_id, method=challenge.method, result="failure",
                         reason="account_unavailable", now=utc(state.clock))
            uow.audit("auth.login.failed", resource_type="mfa_challenge", resource_id=challenge.challenge_id,
                      result="denied", reason="account_unavailable", details={"method": challenge.method})
        raise Forbidden("account_unavailable", "This account cannot sign in")
    return signed_in(request, ctx, identity_id=challenge.identity_id, amr=[*challenge.amr, body.method, "mfa"],
                     method=challenge.method, device=challenge.device,
                     delivery=body.refresh_delivery or challenge.delivery, action="auth.login.succeeded",
                     warn_new_device=True, step_up=body.method)
