"""Public DID documents and a person's own identity."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import AalaiError, NotFound
from aalai_common.uow import unit_of_work

from .devices import active_devices, revoke_device
from .did import DID_CONTEXT, identity_did, public_p256_jwk, verification_method
from .identifiers import remove_credential
from .repo import get_identity, get_identity_by_did, pseudonym, set_encryption_key

router = APIRouter()


class EncryptionKeyBody(BaseModel):
    jwk: Any  # validated by public_p256_jwk, so every bad key answers invalid_key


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
