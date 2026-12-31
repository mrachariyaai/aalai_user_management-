"""CloudEvents 1.0 model and helpers."""
from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from .ids import new_id


class CloudEvent(BaseModel):
    specversion: str = "1.0"
    id: str
    source: str
    type: str
    subject: str | None = None
    time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tenantid: str | None = None
    datacontenttype: str = "application/json"
    data: dict = {}


def make_event(source: str, type: str, data: dict, subject: str | None = None,
               tenant_id: str | None = None) -> CloudEvent:
    return CloudEvent(id=new_id("evt"), source=source, type=type, subject=subject,
                      tenantid=tenant_id, data=data)


def type_matches(pattern: str, type: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        return type.startswith(pattern[:-1])
    return pattern == type
