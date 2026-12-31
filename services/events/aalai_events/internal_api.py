"""Internal API: publish events and manage subscriptions. Callable only by AALAI services."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, StringConstraints

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden
from aalai_common.events import CloudEvent
from aalai_common.uow import unit_of_work

from .repo import store_events, upsert_subscription

# "*", an exact type ("audit.recorded"), or a prefix ("audit.*").
EventPattern = Annotated[str, StringConstraints(pattern=r"^(\*|[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?)$")]

router = APIRouter()


class PublishBody(BaseModel):
    events: list[CloudEvent] = Field(max_length=1000)


class SubscriptionBody(BaseModel):
    event_types: list[EventPattern] = Field(min_length=1, max_length=100)


@router.post("/internal/v1/events:publish")
def publish(body: PublishBody, request: Request, ctx: RequestContext = access(AccessClass.INTERNAL)):
    caller = ctx.extra["caller"]
    foreign = sorted({e.source for e in body.events if e.source != caller})
    if foreign:
        raise Forbidden("source_mismatch", "Services may only publish events they are the source of",
                        details={"caller": caller, "sources": foreign})
    with request.app.state.db.transaction() as conn:
        accepted, duplicates = store_events(conn, body.events)
    return {"accepted": accepted, "duplicates": duplicates}


@router.put("/internal/v1/subscriptions/{subscriber}")
def put_subscription(subscriber: str, body: SubscriptionBody, request: Request,
                     ctx: RequestContext = access(AccessClass.INTERNAL)):
    if ctx.extra["caller"] != subscriber:
        raise Forbidden("subscriber_mismatch", "A service may only manage its own subscription")
    with unit_of_work(request.app.state.db, ctx) as uow:
        upsert_subscription(uow.conn, subscriber, body.event_types)
        uow.audit("events.subscription.updated", resource_type="subscription", resource_id=subscriber,
                  details={"event_types": body.event_types})
    return {"subscriber": subscriber, "event_types": body.event_types}
