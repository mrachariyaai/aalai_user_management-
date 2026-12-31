"""A guardian's dependents: the minors they added, each a real AALAI identity with no way to sign in (design §6).

The minor's account data, the guardian's evidence and their Idempotency-Key never go into events, audit records,
logs, errors or paths: a key is kept only as its SHA-256, and the evidence not at all.
"""
from __future__ import annotations

import hashlib
import re

from fastapi import APIRouter, Depends, Header, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from aalai_common.context import RequestContext
from aalai_common.errors import Conflict, NotFound, ValidationFailed
from aalai_common.ids import is_valid_id
from aalai_common.uow import unit_of_work

from . import rules
from .accounts import AccountStore, create_if_missing
from .api import ACCOUNT_RULES, AccountChanges
from .dependents import (add_guardian_link, count_guardian_links, guardian_link, guardian_links, link_for_key,
                         lock_holder)
from .principal import direct_user

router = APIRouter()

IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,200}")  # visible ASCII
KEY_INDEX = "dependents_idempotency_key"  # the unique index a lost race on one key trips


class DependentBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str
    preferred_language: str | None = None
    guardian_evidence: dict | None = None  # the guardian verifier's to check: missing is evidence of nothing


def _required_name(value: str | None) -> str:
    """A dependent keeps a name, so that their guardian can tell them apart."""
    if value is None:
        raise ValidationFailed("invalid_display_name", "A dependent's display name cannot be removed")
    return rules.display_name(value)


# The PATCH /v1/users/me rules, except that a dependent's name cannot be removed.
DEPENDENT_RULES = {**ACCOUNT_RULES, "display_name": _required_name}


def _changes(body: AccountChanges) -> dict:
    """The fields the body names, checked in the model's field order: with several bad ones, the first decides."""
    return {name: DEPENDENT_RULES[name](getattr(body, name))
            for name in AccountChanges.model_fields if name in body.model_fields_set}


def _key_hash(key: str | None) -> str | None:
    """How an Idempotency-Key is stored and found: its SHA-256. The key itself is kept nowhere."""
    if key is None:
        return None
    if not IDEMPOTENCY_KEY.fullmatch(key):
        raise ValidationFailed("invalid_idempotency_key", "An Idempotency-Key is 1 to 200 visible ASCII characters")
    return hashlib.sha256(key.encode()).hexdigest()


def _check_limit(active: int, limit: int) -> None:
    if active >= limit:
        raise Conflict("dependent_limit", f"A person may be the guardian of at most {limit} dependents")


def _item(conn: Connection, accounts: AccountStore, link: dict) -> dict:
    account = accounts.read(conn, link["dependent_id"])
    return {"link_id": link["id"], "type": link["type"],
            "dependent": {"aalai_id": link["dependent_id"], "display_name": account["display_name"],
                          "preferred_language": account["preferred_language"]},
            "verification": {"method": link["verification_method"], "verified_at": link["verified_at"]},
            "created_at": link["created_at"]}


def _lost_key_race(error: IntegrityError) -> bool:
    return getattr(getattr(error.orig, "diag", None), "constraint_name", None) == KEY_INDEX


@router.post("/v1/users/me/dependents", status_code=201)
def add_dependent(body: DependentBody, request: Request, response: Response,
                  idempotency_key: str | None = Header(None, alias="Idempotency-Key"),
                  ctx: RequestContext = Depends(direct_user)):
    """Add a minor: identity mints their AALAI ID, with no identifier, and the caller becomes their guardian. 201
    with the new link, or 200 with the link that an earlier request with the same Idempotency-Key made."""
    changes = {"display_name": rules.display_name(body.display_name)}
    if "preferred_language" in body.model_fields_set:
        changes["preferred_language"] = rules.language_tag(body.preferred_language)
    key_hash = _key_hash(idempotency_key)
    state, holder_id = request.app.state, ctx.principal.sub
    accounts, limit = state.accounts, state.settings.max_dependents
    with state.db.transaction() as conn:
        # Counted before the key is looked up: each read sees what had committed when it began, so the lookup sees any
        # link the count included. A tap racing one with the same key for the last place then gets that link, not 409.
        active = count_guardian_links(conn, holder_id)
        made = link_for_key(conn, holder_id, key_hash) if key_hash else None
        if made is not None:
            response.status_code = 200
            return _item(conn, accounts, made)
        _check_limit(active, limit)  # before anything is minted
    verification = state.guardian_verifier.verify(holder_id, body.guardian_evidence or {})
    minor_id = state.identity.create_user_identity()["id"]
    try:
        with unit_of_work(state.db, ctx) as uow:
            create_if_missing(uow, accounts, holder_id, "request")
            lock_holder(uow.conn, holder_id)
            # Checked again under the lock: a request with the same key, or another add, may have committed since.
            made = link_for_key(uow.conn, holder_id, key_hash) if key_hash else None
            if made is not None:
                response.status_code = 200
                return _item(uow.conn, accounts, made)
            _check_limit(count_guardian_links(uow.conn, holder_id), limit)
            create_if_missing(uow, accounts, minor_id, "dependent")
            # Set even if user.registered created the account first, so that the name is never lost.
            accounts.update_account(uow.conn, minor_id, changes)
            link_id = add_guardian_link(uow.conn, holder_id=holder_id, dependent_id=minor_id,
                                        verification=verification, idempotency_key_hash=key_hash)
            uow.emit("dependent.linked", {"link_id": link_id, "type": "guardian", "holder_id": holder_id,
                                          "dependent_id": minor_id})
            uow.audit("user_profile.dependent.added", resource_type="dependent_link", resource_id=link_id,
                      details={"type": "guardian", "verification_method": verification.method})
            return _item(uow.conn, accounts, guardian_link(uow.conn, holder_id, link_id))
    except IntegrityError as error:
        if not _lost_key_race(error):
            raise
    # A request with the same key linked first, and nothing of this one was written. The identity minted for it stays
    # unlinked, for Plan 6 to sweep.
    with state.db.transaction() as conn:
        response.status_code = 200
        return _item(conn, accounts, link_for_key(conn, holder_id, key_hash))


@router.get("/v1/users/me/dependents")
def my_dependents(request: Request, ctx: RequestContext = Depends(direct_user)):
    """The minors the caller is the guardian of, in the order they were added."""
    accounts = request.app.state.accounts
    with request.app.state.db.transaction() as conn:
        return {"dependents": [_item(conn, accounts, link) for link in guardian_links(conn, ctx.principal.sub)]}


@router.patch("/v1/users/me/dependents/{link_id}")
def edit_dependent(link_id: str, body: AccountChanges, request: Request, ctx: RequestContext = Depends(direct_user)):
    """Edit the account of a minor the caller is the guardian of. 404 for a link that is not the caller's, is no
    longer active or is not a guardian link."""
    changes = _changes(body)
    state = request.app.state
    with unit_of_work(state.db, ctx) as uow:
        link = guardian_link(uow.conn, ctx.principal.sub, link_id) if is_valid_id(link_id, "dep") else None
        if link is None:
            raise NotFound()
        minor_id = link["dependent_id"]
        fields = state.accounts.update_account(uow.conn, minor_id, changes)
        if fields:
            uow.emit("profile.updated", {"identity_id": minor_id, "fields": fields})
            uow.audit("user_profile.dependent.updated", resource_type="dependent_link", resource_id=link_id,
                      details={"fields": fields})
        return _item(uow.conn, state.accounts, link)
