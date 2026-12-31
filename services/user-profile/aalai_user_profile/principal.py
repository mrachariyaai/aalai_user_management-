"""Who may call the public routes: the person themselves."""
from __future__ import annotations

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import Forbidden
from aalai_common.ids import is_valid_id


def direct_user(ctx: RequestContext = access(AccessClass.SELF)) -> RequestContext:
    """Only a signed-in person: no agent or application, nobody acting on their behalf, and no token of
    theirs issued to an application."""
    p = ctx.principal
    if p.kind != "user" or not is_valid_id(p.sub, "usr") or p.act is not None or p.client_id is not None:
        raise Forbidden("user_required", "Only a signed-in person may do this")
    return ctx
