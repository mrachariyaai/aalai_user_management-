"""Registering a passkey, signing in with one, and the sign-in factors a person holds.

A passkey is something the person has, unlocked by something they are or know (user
verification is required), so a sign-in with one is multi-factor on its own.

Registering a passkey and removing a factor follow the rule of ``factors``: once the person holds a
second factor, only a multi-factor session may.
"""
from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden, NotFound, ValidationFailed
from aalai_common.ids import is_valid_id
from aalai_common.uow import unit_of_work

from .factors import first_second_factor_session, guard_factor_change, guard_factor_setup, holds_second_factor
from .identity_client import DeviceInfo, Text
from .logins import direct_user, signed_in
from .mfa import end_codes_of_other_sessions, recovery_codes_left
from .passkeys import DEFAULT_NAME, PasskeyInvalid, held_passkeys, revoke_passkey
from .responses import NO_STORE
from .sessions import record_login, utc
from .totp import revoke_totp, totp_status

log = logging.getLogger("aalai.authentication.passkeys")
router = APIRouter()

METHOD = "passkey"
PASSKEY_AMR = ["passkey", "mfa"]


class RegisterBody(BaseModel):
    credential: dict  # what navigator.credentials.create() gave the page, as JSON
    name: Text | None = Field(None, max_length=100)


class LoginBody(BaseModel):
    challenge_id: str
    credential: dict  # what navigator.credentials.get() gave the page, as JSON
    device: DeviceInfo | None = None
    refresh_delivery: Literal["body", "cookie"] = "body"


@router.post("/v1/auth/passkeys/register/options")
def registration_options(request: Request, ctx: RequestContext = Depends(direct_user)):
    state = request.app.state
    with state.db.transaction() as conn:
        guard_factor_setup(conn, ctx.principal, now=utc(state.clock), max_age_s=state.settings.factor_setup_max_age_s)
        options = state.passkeys.registration_options(conn, ctx.principal.sub)
    return JSONResponse(options, headers=NO_STORE)


@router.post("/v1/auth/passkeys/register/verify", status_code=201)
def register_passkey(body: RegisterBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    if body.name is not None and "\x00" in body.name:  # refused before the challenge is used up
        raise ValidationFailed("invalid_input", "The request contains values that cannot be stored")
    state = request.app.state
    now = utc(state.clock)
    try:
        with unit_of_work(state.db, ctx) as uow:
            # before the challenge is used up
            guard_factor_setup(uow.conn, ctx.principal, now=now, max_age_s=state.settings.factor_setup_max_age_s)
            first = not holds_second_factor(uow.conn, ctx.principal.sub)  # as the guard's lock keeps it
            authenticator_id = state.passkeys.register(uow, ctx.principal.sub, body.credential,
                                                       name=(body.name or "").strip() or DEFAULT_NAME, now=now,
                                                       session_id=first_second_factor_session(ctx.principal, first))
            uow.audit("auth.passkey.registered", resource_type="authenticator", resource_id=authenticator_id)
            if first:  # the recovery codes another session made end with it
                end_codes_of_other_sessions(uow, ctx.principal, now=now)
    except PasskeyInvalid as refused:
        log.info("passkey registration refused (%s)", refused.reason)
        raise
    return {"authenticator_id": authenticator_id}


@router.post("/v1/auth/passkeys/login/options")
def login_options(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """The same answer for everyone: nobody is named, and no account is looked at."""
    challenge_id, options = request.app.state.passkeys.login_options()
    return JSONResponse({"challenge_id": challenge_id, "options": options}, headers=NO_STORE)


def _refused(request: Request, ctx: RequestContext, challenge_id: str, *, identity_id: str | None,
             reason: str) -> None:
    state = request.app.state
    with unit_of_work(state.db, ctx) as uow:
        record_login(uow, identity_id=identity_id, method=METHOD, result="failure", reason=reason,
                     now=utc(state.clock))
        # A client-chosen challenge id is recorded only if it is one: any other text could be personal.
        uow.audit("auth.login.failed", resource_type="challenge",
                  resource_id=challenge_id if is_valid_id(challenge_id, "chl") else None, result="denied",
                  reason=reason, details={"method": METHOD})


@router.post("/v1/auth/passkeys/login/verify")
def login_with_passkey(body: LoginBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """Sign in with the assertion a passkey made for the challenge; it names the person itself."""
    state = request.app.state
    try:
        with unit_of_work(state.db, ctx) as uow:
            identity_id = state.passkeys.authenticate(uow, body.challenge_id, body.credential, now=utc(state.clock))
    except PasskeyInvalid as refused:
        log.info("passkey sign-in refused (%s)", refused.reason)
        _refused(request, ctx, body.challenge_id, identity_id=None, reason=refused.reason)
        raise
    held = state.identity.get_identity(identity_id)
    if held is None or held["status"] != "active":  # they proved who they are, so its state may be told
        _refused(request, ctx, body.challenge_id, identity_id=identity_id, reason="account_unavailable")
        raise Forbidden("account_unavailable", "This account cannot sign in")
    return signed_in(request, ctx, identity_id=identity_id, amr=PASSKEY_AMR, method=METHOD, device=body.device,
                     delivery=body.refresh_delivery, action="auth.login.succeeded", warn_new_device=True)


@router.get("/v1/auth/authenticators")
def my_authenticators(request: Request, ctx: RequestContext = Depends(direct_user)):
    """The person's sign-in factors besides one-time codes: passkeys, the TOTP in use, recovery codes left."""
    with request.app.state.db.transaction() as conn:
        passkeys = held_passkeys(conn, ctx.principal.sub)
        totp = totp_status(conn, ctx.principal.sub)
        left = recovery_codes_left(conn, ctx.principal.sub)
    return {"passkeys": passkeys, "totp": totp, "recovery_codes_left": left}


@router.delete("/v1/auth/authenticators/{authenticator_id}", status_code=204)
def remove_authenticator(authenticator_id: str, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Remove a passkey or the TOTP. Recovery codes go only as a set, when new ones are made."""
    state, sub = request.app.state, ctx.principal.sub
    with unit_of_work(state.db, ctx) as uow:
        guard_factor_change(uow.conn, ctx.principal)
        now = utc(state.clock)
        if revoke_passkey(uow, sub, authenticator_id, now=now):
            action = "auth.passkey.deleted"
        elif revoke_totp(uow.conn, sub, authenticator_id, now=now):
            action = "auth.totp.deleted"  # sign-ins by a code ask for no second factor any more
        else:
            raise NotFound()  # someone else's factor is as unknown as a missing one
        uow.audit(action, resource_type="authenticator", resource_id=authenticator_id)
    return Response(status_code=204)
