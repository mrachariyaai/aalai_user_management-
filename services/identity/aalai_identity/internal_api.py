"""Internal API: identities, their verified identifiers, devices, external links, pseudonyms and clients.

Callable only by AALAI services. An external id names a person in another system: it is personal
data and never reaches errors, logs, events or audit records.
"""
from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Request, Response
from pydantic import AfterValidator, BaseModel, Field

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Conflict, Forbidden, NotFound, ValidationFailed
from aalai_common.uow import unit_of_work

from .clients import find_client
from .devices import add_device, touch_device
from .identifiers import normalize, remove_credential, verified_types
from .repo import (add_external_link, create_identity, get_identity, linked_identity, pseudonym,
                   pseudonyms)

# Agents and applications are created by their owners, with their own keys, not through here.
CREATABLE_KINDS = ("user", "business")
MAX_PSEUDONYM_IDS = 100
SYSTEM_PATTERN = re.compile(r"[a-z][a-z0-9_-]{1,31}")
MAX_EXTERNAL_ID_LENGTH = 200

router = APIRouter()


class IdentifierBody(BaseModel):
    type: str
    value: str


class CreateIdentityBody(BaseModel):
    kind: str
    identifier: IdentifierBody | None = None  # already proven to be the person's, by OTP


def _encodable(value: str) -> str:
    value.encode()  # a lone surrogate cannot be stored
    return value


Text = Annotated[str, AfterValidator(_encodable)]


class DeviceBody(BaseModel):
    device_token: str | None = None
    name: Text | None = Field(None, max_length=100)
    platform: Text | None = Field(None, max_length=50)
    user_agent: Text | None = Field(None, max_length=512)


class ExternalKeyBody(BaseModel):  # in the body, not the path: paths are logged
    system: str
    external_id: Text


class ExternalLinkBody(ExternalKeyBody):
    identity_id: Text


class PseudonymsBody(BaseModel):
    identity_ids: list[str] = Field(max_length=MAX_PSEUDONYM_IDS)


@router.post("/internal/v1/identities", status_code=201)
def create(body: CreateIdentityBody, request: Request,
           ctx: RequestContext = access(AccessClass.INTERNAL,
                                        services=("authentication", "business-profile", "user-profile"))):
    """A new identity. user-profile creates a guardian's minor: a person with no identifier, so with no way to
    sign in. It may create nothing else."""
    caller = ctx.extra["caller"]
    if body.identifier and caller != "authentication":
        raise Forbidden("service_not_allowed",
                        "Only authentication may create an identity with an identifier")
    if caller == "user-profile" and body.kind != "user":
        raise Forbidden("service_not_allowed", "user-profile may create only user identities")
    if body.kind not in CREATABLE_KINDS:
        raise ValidationFailed("invalid_kind", "Only user and business identities can be created here")
    identifier = body.identifier
    normalized = normalize(identifier.type, identifier.value) if identifier else None
    with unit_of_work(request.app.state.db, ctx) as uow:
        identity_id, did = create_identity(uow.conn, body.kind, request.app.state.settings.id_domain)
        if identifier:  # a taken identifier rolls the new identity back with it
            request.app.state.identifiers.add(uow.conn, identity_id, identifier.type, normalized)
        if body.kind == "user":
            uow.emit("user.registered", {"identity_id": identity_id})
        else:
            uow.emit("identity.created", {"identity_id": identity_id, "kind": body.kind})
        uow.audit("identity.created", details={"kind": body.kind},
                  subject_pseudonym=pseudonym(uow.conn, identity_id))
    return {"id": identity_id, "did": did, "kind": body.kind}


@router.post("/internal/v1/identifiers:lookup")
def lookup_identifier(body: IdentifierBody, request: Request,
                      ctx: RequestContext = access(AccessClass.INTERNAL, services=("authentication",))):
    normalized = normalize(body.type, body.value)
    with request.app.state.db.transaction() as conn:
        held = request.app.state.identifiers.find(conn, body.type, normalized)
    if held is None:
        raise NotFound()
    return {"identity_id": held["identity_id"], "status": held["status"]}


@router.post("/internal/v1/identities/{identity_id}/identifiers", status_code=201)
def add_identifier(identity_id: str, body: IdentifierBody, request: Request, response: Response,
                   ctx: RequestContext = access(AccessClass.INTERNAL, services=("authentication",))):
    normalized = normalize(body.type, body.value)
    with unit_of_work(request.app.state.db, ctx) as uow:
        credential_id, created = request.app.state.identifiers.add(
            uow.conn, identity_id, body.type, normalized)
        if created:
            uow.audit("identity.identifier.added", details={"type": body.type},
                      subject_pseudonym=pseudonym(uow.conn, identity_id))
        else:
            response.status_code = 200
    return {"credential_id": credential_id}


@router.delete("/internal/v1/identities/{identity_id}/identifiers/{credential_id}")
def remove_identifier(identity_id: str, credential_id: str, request: Request,
                      ctx: RequestContext = access(AccessClass.INTERNAL, services=("authentication",))):
    """Remove one of the identity's identifiers: ``{"type"}`` of the one removed.

    Each identifier signs in and recovers the account, so removing one is a factor change: the
    person asks authentication (``DELETE /v1/auth/identifiers/{id}``), which guards it. 404 if the
    identifier is not this identity's; 409 ``last_identifier`` for its last one. A removed primary is
    replaced by the oldest remaining identifier of its type.
    """
    with unit_of_work(request.app.state.db, ctx) as uow:
        type = remove_credential(uow.conn, identity_id, credential_id)
        uow.audit("identity.identifier.removed", details={"type": type},
                  subject_pseudonym=pseudonym(uow.conn, identity_id))
    return {"type": type}


@router.post("/internal/v1/identities/{identity_id}/devices:touch")
def touch(identity_id: str, body: DeviceBody, request: Request,
          ctx: RequestContext = access(AccessClass.INTERNAL, services=("authentication",))):
    with unit_of_work(request.app.state.db, ctx) as uow:
        if get_identity(uow.conn, identity_id) is None:
            raise NotFound()
        if body.device_token is not None:
            device_id = touch_device(uow.conn, identity_id, body.device_token)
            if device_id is not None:
                return {"device_id": device_id, "new": False}
        device_id, token = add_device(uow.conn, identity_id, body.name, body.platform, body.user_agent)
        uow.emit("device.registered", {"identity_id": identity_id, "device_id": device_id})
        uow.audit("identity.device.registered", resource_type="device", resource_id=device_id,
                  subject_pseudonym=pseudonym(uow.conn, identity_id))
    return {"device_id": device_id, "new": True, "device_token": token}


def _check_external_key(body: ExternalKeyBody) -> None:
    if not (SYSTEM_PATTERN.fullmatch(body.system) and 0 < len(body.external_id) <= MAX_EXTERNAL_ID_LENGTH):
        raise ValidationFailed("invalid_external_link", "The system name or external id is not valid")


@router.post("/internal/v1/external-links:link")
def link_external_id(body: ExternalLinkBody, request: Request,
                     ctx: RequestContext = access(AccessClass.INTERNAL)):
    _check_external_key(body)
    with unit_of_work(request.app.state.db, ctx) as uow:
        if get_identity(uow.conn, body.identity_id) is None:
            raise NotFound()
        if add_external_link(uow.conn, body.system, body.external_id, body.identity_id):
            uow.audit("identity.external_link.created", details={"system": body.system},
                      subject_pseudonym=pseudonym(uow.conn, body.identity_id))
        elif linked_identity(uow.conn, body.system, body.external_id) != body.identity_id:
            raise Conflict("already_linked", "This external id is linked to another identity")
    return {"identity_id": body.identity_id}


@router.post("/internal/v1/external-links:resolve")
def resolve_external_id(body: ExternalKeyBody, request: Request,
                        ctx: RequestContext = access(AccessClass.INTERNAL)):
    _check_external_key(body)
    with request.app.state.db.transaction() as conn:
        identity_id = linked_identity(conn, body.system, body.external_id)
    if identity_id is None:
        raise NotFound()
    return {"identity_id": identity_id}


@router.get("/internal/v1/identities/{identity_id}")
def get(identity_id: str, request: Request, ctx: RequestContext = access(AccessClass.INTERNAL)):
    """``verified`` lists the types of the identity's identifiers (email, then mobile), never their values."""
    with request.app.state.db.transaction() as conn:
        row = get_identity(conn, identity_id)
        if row is None:
            raise NotFound()
        contacts = request.app.state.identifiers.verified(conn, identity_id)
    return {**{k: row[k] for k in ("id", "kind", "did", "status")}, "verified": verified_types(contacts)}


@router.get("/internal/v1/clients/{client_id}")
def get_client(client_id: str, request: Request,
               ctx: RequestContext = access(AccessClass.INTERNAL, services=("authentication",))):
    with request.app.state.db.transaction() as conn:
        client = find_client(conn, client_id)
    if client is None:
        raise NotFound()
    return client


@router.post("/internal/v1/pseudonyms:compute")
def compute_pseudonyms(body: PseudonymsBody, request: Request,
                       ctx: RequestContext = access(AccessClass.INTERNAL)):
    with request.app.state.db.transaction() as conn:
        return {"pseudonyms": pseudonyms(conn, body.identity_ids)}
