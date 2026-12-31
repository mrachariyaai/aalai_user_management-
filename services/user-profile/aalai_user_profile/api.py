"""A person's own account. Account data never goes into events, audit records, logs or paths."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from aalai_common.context import RequestContext
from aalai_common.uow import unit_of_work

from .principal import direct_user

router = APIRouter()


@router.get("/v1/users/me")
def me(request: Request, ctx: RequestContext = Depends(direct_user)):
    """The person's account. Created here if their registration has not arrived (or never will)."""
    accounts = request.app.state.accounts
    with unit_of_work(request.app.state.db, ctx) as uow:
        if accounts.ensure(uow.conn, ctx.principal.sub):
            uow.audit("user_profile.account.created", details={"trigger": "request"})
        return accounts.read(uow.conn, ctx.principal.sub)
