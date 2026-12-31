"""Unit of work: one transaction carrying state changes, their events and their audit records."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy.engine import Connection

from .audit import AuditRecord, audit_event
from .context import RequestContext
from .db import Database
from .events import make_event
from .outbox import write_event


class UoW:
    def __init__(self, conn: Connection, ctx: RequestContext, tenant_id: str | None):
        self.conn = conn
        self.ctx = ctx
        self.tenant_id = tenant_id
        self.audited = False

    def emit(self, type: str, data: dict, subject: str | None = None, tenant_id: str | None = None) -> None:
        write_event(self.conn, make_event(self.ctx.service, type, data, subject=subject,
                                          tenant_id=tenant_id or self.tenant_id))

    def audit(self, action: str, *, resource_type: str | None = None, resource_id: str | None = None,
              result: str = "success", reason: str | None = None, details: dict | None = None,
              subject_pseudonym: str | None = None, tenant_id: str | None = None) -> AuditRecord:
        record = build_audit_record(self.ctx, action, resource_type=resource_type,
                                    resource_id=resource_id, result=result, reason=reason,
                                    details=details, subject_pseudonym=subject_pseudonym,
                                    tenant_id=tenant_id or self.tenant_id)
        write_event(self.conn, audit_event(record))
        self.audited = True
        return record


def build_audit_record(ctx: RequestContext, action: str, **kw) -> AuditRecord:
    p = ctx.principal
    if p is not None:
        actor_id, actor_type, behalf = p.sub, p.kind, p.act
    elif ctx.is_system:
        actor_id, actor_type, behalf = ctx.service, "service", None
    else:
        actor_id, actor_type, behalf = None, "anonymous", None
    tenant_id = kw.pop("tenant_id", None) or ctx.tenant_id
    return AuditRecord(source_service=ctx.service, actor_id=actor_id, actor_type=actor_type,
                       on_behalf_of=behalf, tenant_id=tenant_id, action=action,
                       request_id=ctx.request_id, trace_id=ctx.trace_id, ip=ctx.ip,
                       user_agent=ctx.user_agent, details=kw.pop("details", None) or {},
                       **{k: v for k, v in kw.items() if v is not None})


@contextmanager
def unit_of_work(db: Database, ctx: RequestContext, *, tenant_id: str | None = None,
                 platform_scope: bool = False) -> Iterator[UoW]:
    scope_tenant = tenant_id if tenant_id is not None else ctx.tenant_id
    with db.transaction(tenant_id=scope_tenant, platform_scope=platform_scope) as conn:
        uow = UoW(conn, ctx, scope_tenant)
        yield uow
    if uow.audited:
        ctx.audited = True
