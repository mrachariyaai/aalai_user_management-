"""Audit APIs: a person's own audit trail, and chain verification for services."""
from __future__ import annotations

from fastapi import APIRouter, Query, Request
from sqlalchemy import text

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext

from .chain import FIELDS, verify_chain

MAX_LIMIT = 200

router = APIRouter()


@router.get("/v1/audit/events")
def my_audit_events(request: Request, limit: int = Query(50, ge=1, le=MAX_LIMIT),
                    before: int | None = Query(None, ge=1),
                    ctx: RequestContext = access(AccessClass.SELF)):
    """Audit records where the signed-in caller is the actor, newest first."""
    with request.app.state.db.transaction() as conn:
        rows = conn.execute(text(
            f"select seq, recorded_at, {', '.join(FIELDS)} from audit_events"
            " where actor_id = :sub and (cast(:before as bigint) is null or seq < :before)"
            " order by seq desc limit :n"),
            {"sub": ctx.principal.sub, "before": before, "n": limit + 1}).mappings().all()
    items = [dict(r) for r in rows[:limit]]
    return {"items": items, "next_before": items[-1]["seq"] if len(rows) > limit else None}


@router.get("/internal/v1/audit/verify")
def verify(request: Request, ctx: RequestContext = access(AccessClass.INTERNAL)):
    with request.app.state.db.transaction() as conn:
        ok, checked, first_bad = verify_chain(conn)
    return {"ok": ok, "checked": checked, "first_bad_seq": first_bad}
