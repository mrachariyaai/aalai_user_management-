"""Internal API: create and look up identities, compute pseudonyms. Callable only by AALAI services."""
from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import NotFound, ValidationFailed
from aalai_common.uow import unit_of_work

from .repo import create_identity, get_identity, pseudonym, pseudonyms

# Agents and applications are created by their owners, with their own keys, not through here.
CREATABLE_KINDS = ("user", "business")
MAX_PSEUDONYM_IDS = 100

router = APIRouter()


class CreateIdentityBody(BaseModel):
    kind: str


class PseudonymsBody(BaseModel):
    identity_ids: list[str] = Field(max_length=MAX_PSEUDONYM_IDS)


@router.post("/internal/v1/identities", status_code=201)
def create(body: CreateIdentityBody, request: Request,
           ctx: RequestContext = access(AccessClass.INTERNAL,
                                        services=("authentication", "business-profile"))):
    if body.kind not in CREATABLE_KINDS:
        raise ValidationFailed("invalid_kind", "Only user and business identities can be created here")
    with unit_of_work(request.app.state.db, ctx) as uow:
        identity_id, did = create_identity(uow.conn, body.kind, request.app.state.settings.id_domain)
        if body.kind == "user":
            uow.emit("user.registered", {"identity_id": identity_id})
        else:
            uow.emit("identity.created", {"identity_id": identity_id, "kind": body.kind})
        uow.audit("identity.created", details={"kind": body.kind},
                  subject_pseudonym=pseudonym(uow.conn, identity_id))
    return {"id": identity_id, "did": did, "kind": body.kind}


@router.get("/internal/v1/identities/{identity_id}")
def get(identity_id: str, request: Request, ctx: RequestContext = access(AccessClass.INTERNAL)):
    with request.app.state.db.transaction() as conn:
        row = get_identity(conn, identity_id)
    if row is None:
        raise NotFound()
    return {k: row[k] for k in ("id", "kind", "did", "status")}


@router.post("/internal/v1/pseudonyms:compute")
def compute_pseudonyms(body: PseudonymsBody, request: Request,
                       ctx: RequestContext = access(AccessClass.INTERNAL)):
    with request.app.state.db.transaction() as conn:
        return {"pseudonyms": pseudonyms(conn, body.identity_ids)}
