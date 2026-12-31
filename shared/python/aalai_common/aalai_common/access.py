"""Route access classes. Every route declares exactly one; a test proves none is missing.

A person's token issued to an application (``client_id`` naming a client other than the subject) is
the application's, not the person's: SELF, TENANT and PLATFORM routes refuse it with 403
``user_required`` unless the route opts in with ``application_tokens=True``. A client's own token
(client credentials: ``client_id`` = ``sub``) is the client itself and is not refused. CONSENT is
left to the Consent Manager (Plan 6); PUBLIC and INTERNAL routes take no person's token.
"""
from __future__ import annotations

import enum
from typing import Protocol

from fastapi import Depends, FastAPI, Request
from fastapi.routing import APIRoute, iter_route_contexts
from pydantic import BaseModel

from .context import RequestContext
from .errors import AalaiError, Forbidden, Unauthorized
from .ids import is_valid_id
from .kv import KV
from .tokens import Principal

TENANT_HEADER = "x-aalai-tenant"
EXEMPT_PATHS = {"/healthz", "/readyz", "/metrics", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


class AccessClass(str, enum.Enum):
    PUBLIC = "public"
    SELF = "self"
    TENANT = "tenant"
    CONSENT = "consent"
    PLATFORM = "platform"
    INTERNAL = "internal"


# The classes that refuse an application's token unless the route opts in.
PERSON_CLASSES = frozenset({AccessClass.SELF, AccessClass.TENANT, AccessClass.PLATFORM})


def is_application_bound(principal: Principal) -> bool:
    """Whether this is someone's token held by an application: issued to a client other than the subject."""
    return principal.client_id is not None and principal.client_id != principal.sub


class Decision(BaseModel):
    allow: bool
    reason: str


class AuthzClient(Protocol):
    def check(self, principal: Principal, permission: str, tenant_id: str | None,
              resource: dict | None = None) -> Decision: ...


class StaticAuthz:
    """Test double: rules map (subject, tenant or None) -> permissions ('*' = all)."""

    def __init__(self, rules: dict[tuple[str, str | None], set[str]]):
        self.rules = rules

    def check(self, principal, permission, tenant_id, resource=None):
        perms = self.rules.get((principal.sub, tenant_id), set())
        ok = permission in perms or "*" in perms
        return Decision(allow=ok, reason="static_rule" if ok else "no_matching_role")


class ServiceAuthz:
    """Asks the authorization service; caches answers briefly; fails closed."""

    def __init__(self, client, kv: KV, ttl_s: int = 30):
        self.client = client
        self.kv = kv
        self.ttl_s = ttl_s

    def check(self, principal, permission, tenant_id, resource=None):
        key = (f"authz:{principal.sub}:{principal.act or '-'}:{principal.client_id or '-'}:{tenant_id or '-'}"
               f":{permission}")
        if resource is None:
            cached = self.kv.get(key)
            if cached is not None:
                return Decision.model_validate_json(cached)
        try:
            body = self.client.post("/internal/v1/decide", json={
                "principal": principal.model_dump(), "permission": permission,
                "tenant_id": tenant_id, "resource": resource})
            decision = Decision.model_validate(body)
        except AalaiError as e:
            if e.status >= 500:
                return Decision(allow=False, reason="authz_unavailable")
            raise
        if resource is None:
            self.kv.set(key, decision.model_dump_json(), ttl_s=self.ttl_s)
        return decision


def _bearer(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and token else None


class _AccessDep:
    def __init__(self, cls: AccessClass, permission: str | None, services: tuple[str, ...],
                 application_tokens: bool = False):
        if cls in (AccessClass.TENANT, AccessClass.PLATFORM) and not permission:
            raise ValueError(f"{cls.value} routes need a permission")
        if application_tokens and cls not in PERSON_CLASSES:
            raise ValueError(f"{cls.value} routes cannot opt in to application tokens")
        self.cls = cls
        self.permission = permission
        self.services = set(services)
        self.application_tokens = application_tokens

    def __call__(self, request: Request) -> RequestContext:
        ctx: RequestContext = request.state.ctx
        ctx.extra["access"] = self.cls.value
        if self.cls is AccessClass.PUBLIC:
            return ctx
        token = _bearer(request)
        if self.cls is AccessClass.INTERNAL:
            if not token:
                raise Unauthorized("unauthenticated", "Service token required")
            caller = request.app.state.service_verifier.verify(token)
            ctx.extra["caller"] = caller  # verified; recorded even if this caller is refused
            if self.services and caller not in self.services:
                raise Forbidden("service_not_allowed", f"Service {caller!r} may not call this endpoint")
            return ctx
        if not token:
            raise Unauthorized("unauthenticated", "Sign-in required")
        ctx.principal = request.app.state.verifier.verify(token)
        if self.cls in PERSON_CLASSES and not self.application_tokens and is_application_bound(ctx.principal):
            raise Forbidden("user_required", "Only a signed-in person may do this, not an application")
        if self.cls is AccessClass.TENANT:
            tenant = request.headers.get(TENANT_HEADER)
            if not tenant or not is_valid_id(tenant, "ten"):
                raise AalaiError("tenant_required", "A valid X-AALAI-Tenant header is required", status=400)
            ctx.tenant_id = tenant  # set first, so a denial is recorded against the targeted tenant
            self._decide(request, ctx.principal, tenant)
        elif self.cls is AccessClass.PLATFORM:
            if "mfa" not in ctx.principal.amr:
                raise Forbidden("mfa_required", "Multi-factor sign-in is required")
            self._decide(request, ctx.principal, None)
            ctx.extra["platform_admin"] = True  # the only key to uow.platform_unit_of_work
        return ctx

    def _decide(self, request: Request, principal: Principal, tenant: str | None) -> None:
        decision = request.app.state.authz.check(principal, self.permission, tenant)
        if not decision.allow:
            raise Forbidden("forbidden", "Not permitted", details={"reason": decision.reason})


def access(cls: AccessClass, permission: str | None = None, *, services: tuple[str, ...] = (),
           application_tokens: bool = False):
    """Declare a route's access class. Returns the RequestContext as a dependency value.

    ``application_tokens=True`` lets a SELF, TENANT or PLATFORM route take a person's token held by an
    application (``is_application_bound``); every other such route refuses one, 403 ``user_required``.
    """
    return Depends(_AccessDep(cls, permission, services, application_tokens))


def _access_deps(dependant) -> list[_AccessDep]:
    found = []
    for d in dependant.dependencies:
        if isinstance(d.call, _AccessDep):
            found.append(d.call)
        found.extend(_access_deps(d))
    return found


def route_access(route: APIRoute) -> list[_AccessDep]:
    return _access_deps(route.dependant)


def _api_routes(app: FastAPI):
    """Yield ``(full_path, APIRoute)`` for every API route, including those of included routers.

    FastAPI 0.16x keeps included routers as nested entries in ``app.routes``; iterating it
    directly would miss their routes and let an unclassified one pass unnoticed.
    """
    for rc in iter_route_contexts(app.routes):
        route = rc.original_route
        if isinstance(route, APIRoute):
            yield rc.path, route


def unclassified_routes(app: FastAPI) -> list[str]:
    bad = []
    for path, route in _api_routes(app):
        if path not in EXEMPT_PATHS and len(route_access(route)) != 1:
            bad.extend(f"{m} {path}" for m in sorted(route.methods))
    return bad


def install_access_openapi(app: FastAPI) -> None:
    """Publish each operation's access class as ``x-aalai-access`` in the OpenAPI document."""
    original = app.openapi

    def openapi():
        if app.openapi_schema:
            return app.openapi_schema
        schema = original()
        for path, route in _api_routes(app):
            deps = route_access(route)
            if len(deps) == 1:
                for m in route.methods:
                    op = schema.get("paths", {}).get(path, {}).get(m.lower())
                    if op is not None:
                        op["x-aalai-access"] = deps[0].cls.value
                        if deps[0].permission:
                            op["x-aalai-permission"] = deps[0].permission
        app.openapi_schema = schema
        return schema

    app.openapi = openapi
