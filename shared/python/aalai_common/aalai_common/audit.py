"""Audit records. Details carry no personal values (enforced by key name)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from .events import CloudEvent
from .ids import new_id

PII_KEYS = {"email", "mobile", "phone", "name", "first_name", "last_name", "dob", "date_of_birth",
            "address", "otp", "password", "token", "secret"}


def _find_pii_key(value) -> str | None:
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).lower() in PII_KEYS:
                return str(k)
            found = _find_pii_key(v)
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for v in value:
            found = _find_pii_key(v)
            if found:
                return found
    return None


class AuditRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("aud"))
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_service: str
    actor_id: str | None = None
    actor_type: Literal["user", "agent", "application", "service", "anonymous"] = "anonymous"
    on_behalf_of: str | None = None
    tenant_id: str | None = None
    action: str
    resource_type: str | None = None
    resource_id: str | None = None
    result: Literal["success", "denied", "error"] = "success"
    reason: str | None = None
    request_id: str | None = None
    trace_id: str | None = None
    ip: str | None = None
    user_agent: str | None = None
    subject_pseudonym: str | None = None
    details: dict = {}

    @field_validator("details")
    @classmethod
    def _no_personal_values(cls, v: dict) -> dict:
        key = _find_pii_key(v)
        if key:
            raise ValueError(f"audit details must not contain personal data (key {key!r})")
        return v


def audit_event(record: AuditRecord) -> CloudEvent:
    return CloudEvent(id=new_id("evt"), source=record.source_service, type="audit.recorded",
                      subject=f"{record.resource_type}/{record.resource_id}" if record.resource_type else None,
                      tenantid=record.tenant_id, data=record.model_dump(mode="json"))
