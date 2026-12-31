"""A person's own account. Account data never goes into events, audit records, logs or paths."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict

from aalai_common.context import RequestContext
from aalai_common.uow import UoW, unit_of_work

from . import rules
from .accounts import AccountStore
from .principal import direct_user

router = APIRouter()

# field -> its rule. Only the fields a request names are checked and applied.
ACCOUNT_RULES = {"display_name": lambda value: None if value is None else rules.display_name(value),
                 "preferred_language": rules.language_tag}
PREFERENCE_RULES = {"channels": rules.channels, "quiet_hours": rules.quiet_hours,
                    "notification_opt_outs": rules.opt_outs}


class AccountChanges(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str | None = None
    preferred_language: str | None = None


class PreferenceChanges(BaseModel):
    model_config = ConfigDict(extra="forbid")
    channels: list | None = None
    quiet_hours: dict | None = None
    notification_opt_outs: list | None = None


def _ensure(uow: UoW, accounts: AccountStore) -> None:
    if accounts.ensure(uow.conn, uow.ctx.principal.sub):
        uow.audit("user_profile.account.created", details={"trigger": "request"})


@router.get("/v1/users/me")
def me(request: Request, ctx: RequestContext = Depends(direct_user)):
    """The person's account. Created here if their registration has not arrived (or never will)."""
    accounts = request.app.state.accounts
    with unit_of_work(request.app.state.db, ctx) as uow:
        _ensure(uow, accounts)
        return accounts.read(uow.conn, ctx.principal.sub)


@router.patch("/v1/users/me")
def edit_me(body: AccountChanges, request: Request, ctx: RequestContext = Depends(direct_user)):
    accounts = request.app.state.accounts
    return _edit(request, ctx, body, ACCOUNT_RULES, accounts.update_account, "user_profile.account.updated")


@router.patch("/v1/users/me/preferences")
def edit_preferences(body: PreferenceChanges, request: Request, ctx: RequestContext = Depends(direct_user)):
    accounts = request.app.state.accounts
    return _edit(request, ctx, body, PREFERENCE_RULES, accounts.update_preferences,
                 "user_profile.preferences.updated")


def _edit(request: Request, ctx: RequestContext, body: BaseModel, checks: dict, update, action: str) -> dict:
    """Check the named fields, apply them, and report what changed: field names only, never values."""
    changes = {name: checks[name](getattr(body, name)) for name in body.model_fields_set}
    accounts = request.app.state.accounts
    identity_id = ctx.principal.sub
    with unit_of_work(request.app.state.db, ctx) as uow:
        _ensure(uow, accounts)
        fields = update(uow.conn, identity_id, changes)
        if fields:
            uow.emit("profile.updated", {"identity_id": identity_id, "fields": fields})
            uow.audit(action, details={"fields": fields})
        return accounts.read(uow.conn, identity_id)
