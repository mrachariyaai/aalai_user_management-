"""Audit APIs: a person's own audit trail, and chain verification for services."""
from __future__ import annotations

from fastapi import APIRouter, Query, Request
from sqlalchemy import text

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext

from .chain import FIELDS, PERSONAL_FIELDS, verify_chain, verify_personal

MAX_LIMIT = 200

# Newest first, one branch per home of ``actor_id`` so each uses its own index: the side table,
# and the chain itself for rows older than the side table.
_COLS = ", ".join(f"coalesce(p.{f}, e.{f}) as {f}" if f in PERSONAL_FIELDS else f"e.{f}" for f in FIELDS)
_SELECT = f"select e.seq, e.recorded_at, {_COLS} from audit_events e"
_PAGE = " and (cast(:before as bigint) is null or e.seq < :before) order by e.seq desc limit :n"
_MY_EVENTS = (
    f"({_SELECT} join audit_personal p on p.seq = e.seq where p.actor_id = :sub{_PAGE})"
    f" union all ({_SELECT} left join audit_personal p on p.seq = e.seq"
    f" where e.actor_id = :sub and e.personal_digest is null{_PAGE})"
    " order by seq desc limit :n"
)

router = APIRouter()


@router.get("/v1/audit/events")
def my_audit_events(request: Request, limit: int = Query(50, ge=1, le=MAX_LIMIT),
                    before: int | None = Query(None, ge=1),
                    ctx: RequestContext = access(AccessClass.SELF)):
    """Audit records where the signed-in caller is the actor, newest first."""
    with request.app.state.db.transaction() as conn:
        rows = conn.execute(text(_MY_EVENTS),
                            {"sub": ctx.principal.sub, "before": before, "n": limit + 1}).mappings().all()
    items = [dict(r) for r in rows[:limit]]
    return {"items": items, "next_before": items[-1]["seq"] if len(rows) > limit else None}


@router.get("/internal/v1/audit/verify")
def verify(request: Request, ctx: RequestContext = access(AccessClass.INTERNAL)):
    with request.app.state.db.transaction() as conn:
        ok, checked, first_bad = verify_chain(conn)
        personal_ok, personal_checked, personal_first_bad = verify_personal(conn)
    return {"ok": ok, "checked": checked, "first_bad_seq": first_bad, "personal_ok": personal_ok,
            "personal_checked": personal_checked, "personal_first_bad_seq": personal_first_bad}
