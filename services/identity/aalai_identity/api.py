"""Public DID documents, a person's own identity, applications and agents, and checking credentials
and cards."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.engine import RowMapping

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import AalaiError, Forbidden, NotFound
from aalai_common.uow import unit_of_work

from .card import issue_card, verify_card
from .clients import (owned_agent, owned_agents, owned_application, owned_applications, register_agent,
                      register_application)
from .devices import active_devices, revoke_device
from .did import DID_CONTEXT, identity_did, public_p256_jwk, verification_method
from .identifiers import remove_credential
from .internal_api import Text
from .repo import get_identity, get_identity_by_did, pseudonym, set_encryption_key
from .vc import TokenRejected, issue_vc, iso_utc, verify_vc

CONTACT_VC = "AalaiVerifiedContact"
CONTACT_TYPES = ("email", "mobile")  # the order "verified" lists them in

router = APIRouter()


class EncryptionKeyBody(BaseModel):
    jwk: Any  # validated by public_p256_jwk, so every bad key answers invalid_key


class CredentialBody(BaseModel):
    credential: str


class CardBody(BaseModel):
    payload: str


class ApplicationBody(BaseModel):
    name: Text = Field(min_length=1, max_length=100)
    client_type: Literal["public", "confidential"]
    redirect_uris: list[str]  # checked by register_application, so a bad one answers invalid_redirect_uri
    jwk: Any = None
    key_proof: Any = None  # required with jwk; checked by register_application


class AgentBody(BaseModel):
    name: Text = Field(min_length=1, max_length=100)
    description: Text = Field(max_length=500)
    signing_jwk: Any
    encryption_jwk: Any
    key_proof: Any = None  # signed with signing_jwk; a missing one answers invalid_key_proof


def _direct_user(ctx: RequestContext = access(AccessClass.SELF)) -> RequestContext:
    """Only the person: no agent or application, nobody acting on their behalf, and no token of theirs
    issued to an application (which would let it register clients, or read theirs, in their name)."""
    p = ctx.principal
    if p.kind != "user" or p.act is not None or p.client_id is not None:
        raise Forbidden("user_required", "Only a signed-in person may do this")
    return ctx


def _now(request: Request) -> datetime:
    return datetime.fromtimestamp(request.app.state.clock(), timezone.utc)


def _me_with_contacts(request: Request, identity_id: str) -> tuple[RowMapping, list[RowMapping]]:
    with request.app.state.db.transaction() as conn:
        row = get_identity(conn, identity_id)
        if row is None:
            raise NotFound()
        return row, request.app.state.identifiers.verified(conn, identity_id)


def _active_subject(request: Request, did: str) -> RowMapping:
    """The identity a signed token is about, if it may still be relied on."""
    with request.app.state.db.transaction() as conn:
        row = get_identity_by_did(conn, did)
    if row is None:
        raise TokenRejected("invalid")
    if row["status"] != "active":
        raise TokenRejected("identity_inactive")
    return row


@router.get("/.well-known/did.json")
def platform_did_document(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    return request.app.state.platform_did.document()


@router.get("/id/{ulid}/did.json")
def identity_did_document(ulid: str, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    did = identity_did(request.app.state.settings.id_domain, ulid)
    with request.app.state.db.transaction() as conn:
        row = get_identity_by_did(conn, did)
    if row is None:
        raise NotFound()
    if row["status"] == "deleted":
        raise AalaiError("identity_deleted", "This identity has been deleted", status=410)
    jwk = row["encryption_jwk"]
    return {"@context": [DID_CONTEXT], "id": did,
            "keyAgreement": [verification_method(did, "enc-1", jwk)] if jwk else []}


@router.get("/v1/identity/me")
def me(request: Request, ctx: RequestContext = access(AccessClass.SELF)):
    with request.app.state.db.transaction() as conn:
        row = get_identity(conn, ctx.principal.sub)
        if row is None:
            raise NotFound()
        identifiers = request.app.state.identifiers.masked(conn, row["id"])
    return {**{k: row[k] for k in ("id", "kind", "did", "status", "created_at")}, "identifiers": identifiers}


@router.delete("/v1/identity/me/identifiers/{credential_id}", status_code=204)
def remove_identifier(credential_id: str, request: Request, ctx: RequestContext = access(AccessClass.SELF)):
    with unit_of_work(request.app.state.db, ctx) as uow:
        type = remove_credential(uow.conn, ctx.principal.sub, credential_id)
        uow.audit("identity.identifier.removed", details={"type": type},
                  subject_pseudonym=pseudonym(uow.conn, ctx.principal.sub))


@router.get("/v1/identity/me/devices")
def my_devices(request: Request, ctx: RequestContext = access(AccessClass.SELF)):
    with request.app.state.db.transaction() as conn:
        return active_devices(conn, ctx.principal.sub)


@router.delete("/v1/identity/me/devices/{device_id}", status_code=204)
def remove_device(device_id: str, request: Request, ctx: RequestContext = access(AccessClass.SELF)):
    with unit_of_work(request.app.state.db, ctx) as uow:
        if not revoke_device(uow.conn, ctx.principal.sub, device_id):
            raise NotFound()
        uow.emit("device.revoked", {"identity_id": ctx.principal.sub, "device_id": device_id})
        uow.audit("identity.device.revoked", resource_type="device", resource_id=device_id,
                  subject_pseudonym=pseudonym(uow.conn, ctx.principal.sub))


@router.put("/v1/identity/me/encryption-key")
def put_encryption_key(body: EncryptionKeyBody, request: Request,
                       ctx: RequestContext = access(AccessClass.SELF)):
    jwk = public_p256_jwk(body.jwk)
    with unit_of_work(request.app.state.db, ctx) as uow:
        if not set_encryption_key(uow.conn, ctx.principal.sub, jwk):
            raise NotFound()
        uow.audit("identity.encryption_key.set",
                  subject_pseudonym=pseudonym(uow.conn, ctx.principal.sub))
    return {"jwk": jwk}


@router.get("/v1/identity/me/credentials")
def my_credentials(request: Request, ctx: RequestContext = access(AccessClass.SELF)):
    """Credentials are signed afresh on each call; none is stored."""
    row, contacts = _me_with_contacts(request, ctx.principal.sub)
    state, now = request.app.state, _now(request)
    return {"credentials": [
        issue_vc(state.platform_did, row["did"], CONTACT_VC,
                 {"contactType": c["type"], "verifiedAt": iso_utc(c["verified_at"])}, now=now)
        for c in contacts]}


@router.post("/v1/identity/credentials:verify")
def verify_credential(body: CredentialBody, request: Request,
                      ctx: RequestContext = access(AccessClass.PUBLIC)):
    result = dict.fromkeys(("type", "subject", "issuer", "expires_at", "reason"))
    try:
        payload = verify_vc(request.app.state.platform_did, body.credential, _now(request))
        _active_subject(request, payload["sub"])
    except TokenRejected as e:
        return {"valid": False, **result, "reason": e.reason}
    return {"valid": True, **result, "type": payload["vc"]["type"][-1], "subject": payload["sub"],
            "issuer": payload["iss"], "expires_at": iso_utc(payload["exp"])}


@router.get("/v1/identity/me/card")
def my_card(request: Request, ctx: RequestContext = access(AccessClass.SELF)):
    row, contacts = _me_with_contacts(request, ctx.principal.sub)
    state, now = request.app.state, _now(request)
    held = {c["type"] for c in contacts}
    verified = [t for t in CONTACT_TYPES if t in held]
    payload = issue_card(state.platform_did, row["did"], row["id"], verified, now)
    return {"aalai_id": row["id"], "did": row["did"], "kind": row["kind"], "verified": verified,
            "issued_at": iso_utc(now), "qr_payload": payload,
            "nfc_uri": f"{state.settings.public_base_url}/v1/identity/card:verify?t={payload}"}


@router.post("/v1/identity/card:verify")
def verify_card_payload(body: CardBody, request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    try:
        payload = verify_card(request.app.state.platform_did, body.payload, _now(request))
        row = _active_subject(request, payload["sub"])
    except TokenRejected as e:
        # The contract names three reasons; a card from the future is just not a valid one.
        return {"valid": False, "reason": "invalid" if e.reason == "not_yet_valid" else e.reason}
    return {"valid": True, "aalai_id": row["id"], "did": row["did"], "kind": row["kind"],
            "verified": payload["verified"], "expires_at": iso_utc(payload["exp"])}


def _registered(uow, kind: str, identity_id: str) -> None:
    """The event and audit record of a new application or agent, in its owner's name."""
    owner_id = uow.ctx.principal.sub
    if get_identity(uow.conn, owner_id) is None:
        raise NotFound()  # rolls the registration back
    uow.emit("identity.created", {"identity_id": identity_id, "kind": kind})
    uow.audit(f"identity.{kind}.registered", resource_type=kind, resource_id=identity_id,
              subject_pseudonym=pseudonym(uow.conn, owner_id))


@router.post("/v1/applications", status_code=201)
def create_application(body: ApplicationBody, request: Request,
                       ctx: RequestContext = Depends(_direct_user)):
    with unit_of_work(request.app.state.db, ctx) as uow:
        client_id, did = register_application(
            uow.conn, ctx.principal.sub, request.app.state.settings.id_domain, name=body.name,
            client_type=body.client_type, redirect_uris=body.redirect_uris, jwk=body.jwk,
            key_proof=body.key_proof, now=request.app.state.clock())
        _registered(uow, "application", client_id)
    return {"client_id": client_id, "did": did, "trust_level": "unverified"}


@router.get("/v1/applications")
def my_applications(request: Request, ctx: RequestContext = Depends(_direct_user)):
    with request.app.state.db.transaction() as conn:
        return owned_applications(conn, ctx.principal.sub)


@router.get("/v1/applications/{client_id}")
def my_application(client_id: str, request: Request, ctx: RequestContext = Depends(_direct_user)):
    with request.app.state.db.transaction() as conn:
        application = owned_application(conn, ctx.principal.sub, client_id)
    if application is None:
        raise NotFound()
    return application


@router.post("/v1/agents", status_code=201)
def create_agent(body: AgentBody, request: Request, ctx: RequestContext = Depends(_direct_user)):
    with unit_of_work(request.app.state.db, ctx) as uow:
        agent_id, did = register_agent(
            uow.conn, ctx.principal.sub, request.app.state.settings.id_domain, name=body.name,
            description=body.description, signing_jwk=body.signing_jwk,
            encryption_jwk=body.encryption_jwk, key_proof=body.key_proof, now=request.app.state.clock())
        _registered(uow, "agent", agent_id)
    return {"agent_id": agent_id, "did": did, "permissions": []}


@router.get("/v1/agents")
def my_agents(request: Request, ctx: RequestContext = Depends(_direct_user)):
    with request.app.state.db.transaction() as conn:
        return owned_agents(conn, ctx.principal.sub)


@router.get("/v1/agents/{agent_id}")
def my_agent(agent_id: str, request: Request, ctx: RequestContext = Depends(_direct_user)):
    with request.app.state.db.transaction() as conn:
        agent = owned_agent(conn, ctx.principal.sub, agent_id)
    if agent is None:
        raise NotFound()
    return agent
