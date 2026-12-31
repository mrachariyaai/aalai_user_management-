"""Per-request context shared by middleware, access checks, units of work and audit."""
from __future__ import annotations

from dataclasses import dataclass, field

from .ids import new_ulid
from .tokens import Principal


@dataclass
class RequestContext:
    request_id: str
    trace_id: str
    service: str
    principal: Principal | None = None
    tenant_id: str | None = None
    ip: str | None = None
    user_agent: str | None = None
    route: str | None = None
    is_system: bool = False
    audited: bool = False
    extra: dict = field(default_factory=dict)

    @classmethod
    def system(cls, service: str) -> "RequestContext":
        """Context for background work done by the service itself."""
        import os

        return cls(request_id="sys-" + new_ulid(), trace_id=os.urandom(16).hex(), service=service,
                   is_system=True)
