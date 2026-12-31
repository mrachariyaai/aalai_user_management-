"""Test-only service for the cross-service E2E tests. Not part of the platform."""
from fastapi import APIRouter, Request
from pydantic import BaseModel

from aalai_common.access import AccessClass, access
from aalai_common.app import create_service, serve
from aalai_common.errors import Conflict
from aalai_common.ids import new_id
from aalai_common.uow import unit_of_work

router = APIRouter()


class Thing(BaseModel):
    marker: str


@router.post("/v1/probe/things", status_code=201)
def create_thing(body: Thing, request: Request, ctx=access(AccessClass.PUBLIC)):
    thing_id = new_id("thg")
    with unit_of_work(request.app.state.db, ctx) as uow:
        uow.audit("probe.thing.created", resource_type="thing", resource_id=thing_id,
                  details={"marker": body.marker})
    return {"id": thing_id}


@router.post("/v1/probe/fail")
def fail(ctx=access(AccessClass.PUBLIC)):
    raise Conflict("conflict", "Probe conflict")


def build_app(settings):
    return create_service(settings, title="AALAI Probe (test only)", routers=[router])


if __name__ == "__main__":
    serve("probe", build_app)
