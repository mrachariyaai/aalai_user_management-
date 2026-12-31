"""Event subscriber endpoint: idempotent delivery of broker events to a service's handlers.

Kept out of ``events.py`` so FastAPI can resolve the endpoint's annotations at import time
(``events.py`` uses postponed annotations, under which locally imported types are invisible).
"""
from typing import Callable

from fastapi import APIRouter, Request
from pydantic import BaseModel
from sqlalchemy import text

from .access import AccessClass, access
from .context import RequestContext
from .events import CloudEvent, type_matches
from .uow import UoW, unit_of_work

EventHandler = Callable[[UoW, CloudEvent], None]


class EventEnvelope(BaseModel):
    event: CloudEvent


def _handler_name(pattern: str, fn) -> str:
    return f"{pattern}:{getattr(fn, '__module__', '?')}.{getattr(fn, '__qualname__', repr(fn))}"


def subscriber_router(handlers: dict[str, EventHandler]) -> APIRouter:
    """``POST /internal/v1/events``, callable only by the events service.

    Each matching handler receives a system-context unit of work and the event, and runs in the
    same transaction as its ``event_inbox`` row, so a redelivered event is never handled twice.
    """
    router = APIRouter()

    @router.post("/internal/v1/events", include_in_schema=False)
    def receive(envelope: EventEnvelope, request: Request,
                ctx: RequestContext = access(AccessClass.INTERNAL, services=("events",))):
        event = envelope.event
        handled = []
        for pattern, fn in handlers.items():
            if not type_matches(pattern, event.type):
                continue
            name = _handler_name(pattern, fn)
            system = RequestContext.system(ctx.service)
            system.request_id, system.trace_id = ctx.request_id, ctx.trace_id
            with unit_of_work(request.app.state.db, system) as uow:
                fresh = uow.conn.execute(text(
                    "insert into event_inbox (event_id, handler) values (:e, :h)"
                    " on conflict do nothing returning event_id"), {"e": event.id, "h": name}).first()
                if fresh:
                    fn(uow, event)
                    handled.append(name)
        return {"handled": handled}

    return router
