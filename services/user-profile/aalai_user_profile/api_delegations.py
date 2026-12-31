"""Family delegates, chosen by invite (design §6, P21–P25). An adult invites, the person they give the code to accepts
it signed in, and either of them can end the link. Each sees the other's display name.

An invite code travels only in a request or response body, and in a response only once: never in a path, an event, an
audit record, a log or an error. Audit records name the link or the invite, and keep the other person's AALAI ID out.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Path, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.engine import Connection

from aalai_common.context import RequestContext
from aalai_common.errors import Conflict, NotFound
from aalai_common.ids import is_valid_id
from aalai_common.uow import unit_of_work

from .accounts import AccountStore, create_if_missing
from .delegations import (accept_invite, cancel_invite, count_delegates, count_open_invites, create_invite,
                          delegate_limit, delegates_of, delegation_link, delegations_held, end_delegation,
                          open_invites)
from .dependents import lock_holder
from .principal import direct_user

router = APIRouter()


class InviteBody(BaseModel):
    """Empty, or no body at all: a delegation records no scopes (P22), so a field is refused, never ignored."""
    model_config = ConfigDict(extra="forbid")


class AcceptBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    invite_code: str  # of any length: every code that opens no invite gets the same answer


def _now(request: Request) -> datetime:
    return datetime.fromtimestamp(request.app.state.clock(), timezone.utc)


def _person(conn: Connection, accounts: AccountStore, identity_id: str) -> dict:
    """The other side of a link, as each side sees them."""
    return {"aalai_id": identity_id, "display_name": accounts.read(conn, identity_id)["display_name"]}


@router.post("/v1/users/me/delegations", status_code=201)
def invite_delegate(request: Request, body: InviteBody | None = None, ctx: RequestContext = Depends(direct_user)):
    """A one-time code for the person the caller chooses as a family delegate. It is shown here, and never again."""
    state, adult_id = request.app.state, ctx.principal.sub
    settings = state.settings
    with unit_of_work(state.db, ctx) as uow:
        create_if_missing(uow, state.accounts, adult_id, "request")
        lock_holder(uow.conn, adult_id)
        now = _now(request)
        if count_delegates(uow.conn, adult_id) >= settings.max_delegates:
            raise delegate_limit(settings.max_delegates)
        if count_open_invites(uow.conn, adult_id, now=now) >= settings.max_open_invites:
            raise Conflict("invite_limit", f"A person may have at most {settings.max_open_invites} open invites")
        invite_id, code, expires_at = create_invite(uow.conn, adult_id, now=now,
                                                    ttl_s=settings.delegation_invite_ttl_s)
        uow.audit("user_profile.delegation.invited", resource_type="delegation_invite", resource_id=invite_id)
    return {"invite_id": invite_id, "invite_code": code, "expires_at": expires_at}


@router.post("/v1/users/me/delegations:accept", status_code=201)
def accept_delegation(body: AcceptBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Become the family delegate of the person whose invite this code opens."""
    state, delegate_id = request.app.state, ctx.principal.sub
    with unit_of_work(state.db, ctx) as uow:
        create_if_missing(uow, state.accounts, delegate_id, "request")  # the link's holder needs an account
        link_id, grantor_id = accept_invite(uow.conn, body.invite_code, delegate_id, now=_now(request),
                                            max_delegates=state.settings.max_delegates)
        uow.emit("dependent.linked", {"link_id": link_id, "type": "family_delegate", "holder_id": delegate_id,
                                      "dependent_id": grantor_id})
        uow.audit("user_profile.delegation.accepted", resource_type="dependent_link", resource_id=link_id,
                  details={"type": "family_delegate"})
        return {"link_id": link_id, "type": "family_delegate",
                "grantor": _person(uow.conn, state.accounts, grantor_id),
                "created_at": delegation_link(uow.conn, link_id)["created_at"]}


@router.get("/v1/users/me/delegations")
def my_delegations(request: Request, ctx: RequestContext = Depends(direct_user)):
    """The caller's delegates, the people the caller is a delegate of, and the caller's open invites, never a code."""
    state, me = request.app.state, ctx.principal.sub
    accounts, now = state.accounts, _now(request)
    with state.db.transaction() as conn:
        return {
            "delegates": [{"link_id": link["id"], "delegate": _person(conn, accounts, link["holder_id"]),
                           "created_at": link["created_at"]} for link in delegates_of(conn, me)],
            "delegated_to_me": [{"link_id": link["id"], "grantor": _person(conn, accounts, link["dependent_id"]),
                                 "created_at": link["created_at"]} for link in delegations_held(conn, me)],
            "invites": [{"invite_id": invite["id"], "created_at": invite["created_at"],
                         "expires_at": invite["expires_at"]} for invite in open_invites(conn, me, now=now)],
        }


@router.delete("/v1/users/me/delegations/{id}", status_code=204)
def end_or_cancel(request: Request, delegation_id: str = Path(alias="id"),
                  ctx: RequestContext = Depends(direct_user)):
    """End a delegation the caller is on (its ``dep_`` ID), or cancel an open invite of the caller's (its ``dli_`` ID).
    404 for any other ID, a malformed one included."""
    state, caller = request.app.state, ctx.principal.sub
    with unit_of_work(state.db, ctx) as uow:
        now = _now(request)
        if is_valid_id(delegation_id, "dli") and cancel_invite(uow.conn, delegation_id, caller, now=now):
            uow.audit("user_profile.delegation.invite_cancelled", resource_type="delegation_invite",
                      resource_id=delegation_id)
        elif is_valid_id(delegation_id, "dep") and (ended := end_delegation(uow.conn, delegation_id, caller,
                                                                             now=now)):
            link, reason = ended
            uow.emit("dependent.unlinked", {"link_id": link["id"], "type": link["type"],
                                            "holder_id": link["holder_id"], "dependent_id": link["dependent_id"],
                                            "reason": reason})
            uow.audit("user_profile.delegation.ended", resource_type="dependent_link", resource_id=link["id"],
                      details={"reason": reason})
        else:
            raise NotFound()
    return Response(status_code=204)
