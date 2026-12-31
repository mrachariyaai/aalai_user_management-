"""Internal API, for AALAI services only. An AALAI ID travels in the body: paths are logged."""
from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import ValidationFailed
from aalai_common.ids import is_valid_id
from aalai_common.uow import unit_of_work

from .accounts import create_if_missing
from .sections import VAULT_SECTIONS, record_section

router = APIRouter()


class VaultSectionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identity_id: str
    section: str
    version: int = Field(strict=True, ge=1, le=2**53)


@router.put("/internal/v1/vault-sections")
def record_vault_section(body: VaultSectionBody, request: Request,
                         ctx: RequestContext = access(AccessClass.INTERNAL, services=("data-vault",))):
    """data-vault reports that a section of a person's vault now stands at ``version``."""
    if not is_valid_id(body.identity_id, "usr"):
        raise ValidationFailed("invalid_identity_id", "A person's AALAI ID is needed")
    if body.section not in VAULT_SECTIONS:
        raise ValidationFailed("invalid_section", "A section is one of " + ", ".join(VAULT_SECTIONS))
    with unit_of_work(request.app.state.db, ctx) as uow:
        create_if_missing(uow, request.app.state.accounts, body.identity_id, "vault_section")
        recorded = record_section(uow.conn, body.identity_id, body.section, body.version)
        if recorded["changed"]:
            metadata = {"section": body.section, "version": body.version}
            uow.emit("vault.section_updated", {"identity_id": body.identity_id, **metadata})
            uow.audit("user_profile.vault_section.recorded", details=metadata)
    return recorded
