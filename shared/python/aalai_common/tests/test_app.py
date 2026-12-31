import json
import threading

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel
from sqlalchemy import text

from aalai_common.access import (AccessClass, ServiceAuthz, StaticAuthz, access, is_application_bound,
                                 unclassified_routes)
from aalai_common.app import create_service
from aalai_common.config import ServiceSettings
from aalai_common.context import RequestContext
from aalai_common.errors import Conflict, ServiceUnavailable
from aalai_common.events import make_event
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner, generate_service_keys
from aalai_common.testing import CapturingPublisher, TestIssuer
from aalai_common.uow import platform_unit_of_work, unit_of_work

TEN_A = "ten_01JAAAAAAAAAAAAAAAAAAAAAAA"
TEN_B = "ten_01JBBBBBBBBBBBBBBBBBBBBBBB"
APP = "app_01JCCCCCCCCCCCCCCCCCCCCCCC"  # an application holding a person's token


class Body(BaseModel):
    name_of_thing: str


class Marker(BaseModel):
    marker: str


def _router():
    r = APIRouter()

    @r.get("/v1/probe/public")
    def public(ctx: RequestContext = access(AccessClass.PUBLIC)):
        return {"ok": True}

    @r.get("/v1/probe/me")
    def me(ctx: RequestContext = access(AccessClass.SELF)):
        return {"sub": ctx.principal.sub}

    @r.get("/v1/probe/tenant")
    def tenant(ctx: RequestContext = access(AccessClass.TENANT, "probe.read")):
        return {"tenant": ctx.tenant_id}

    @r.get("/v1/probe/platform")
    def platform(ctx: RequestContext = access(AccessClass.PLATFORM, "platform.probe.read")):
        return {"ok": True}

    @r.post("/v1/probe/plain")
    def plain(body: Body, ctx: RequestContext = access(AccessClass.PUBLIC)):
        return {"ok": True}

    @r.post("/v1/probe/audited", status_code=201)
    def audited(ctx: RequestContext = access(AccessClass.SELF)):
        from fastapi import Request  # noqa: F401
        with unit_of_work(_state["app"].state.db, ctx) as uow:
            uow.audit("probe.thing.created", resource_type="thing", resource_id="t1")
        return {"ok": True}

    @r.post("/v1/probe/conflict")
    def conflict(ctx: RequestContext = access(AccessClass.PUBLIC)):
        raise Conflict("already_exists", "Thing exists")

    @r.post("/v1/probe/marker")
    def marker(body: Marker, ctx: RequestContext = access(AccessClass.PUBLIC)):
        with unit_of_work(_state["app"].state.db, ctx) as uow:
            uow.audit("probe.marked", details={"marker": body.marker})
        return {"ok": True}

    @r.post("/v1/probe/store-text")
    def store_text(body: Marker, ctx: RequestContext = access(AccessClass.PUBLIC)):
        with unit_of_work(_state["app"].state.db, ctx) as uow:
            uow.conn.execute(text("select cast(:v as text)"), {"v": body.marker})
        return {"ok": True}

    @r.post("/v1/probe/async-plain")
    async def async_plain(ctx: RequestContext = access(AccessClass.PUBLIC)):
        _state["loop_thread"] = threading.get_ident()
        return {"ok": True}

    @r.get("/v1/probe/platform-count")
    def platform_count(ctx: RequestContext = access(AccessClass.PLATFORM, "platform.probe.read")):
        with platform_unit_of_work(_state["app"].state.db, ctx, purpose="probe count") as uow:
            n = uow.conn.execute(text("select count(*) from event_outbox")).scalar()
        return {"n": n}

    @r.get("/v1/probe/self-tries-platform")
    def self_tries_platform(ctx: RequestContext = access(AccessClass.SELF)):
        with platform_unit_of_work(_state["app"].state.db, ctx, purpose="sneaky"):
            pass
        return {"ok": True}

    @r.post("/v1/probe/rfc6749-error")
    def rfc6749_error(ctx: RequestContext = access(AccessClass.PUBLIC)):
        from fastapi.responses import JSONResponse
        return JSONResponse({"error": "invalid_grant", "error_description": "No", "request_id": "x"},
                            status_code=400)

    @r.post("/internal/v1/probe")
    def internal(ctx: RequestContext = access(AccessClass.INTERNAL, services=("events",))):
        return {"caller": ctx.extra["caller"]}

    return r


_state = {}
HANDLED = []


def _on_thing(uow, event):
    HANDLED.append(event.id)
    uow.emit("probe.reacted", {"to": event.id})


@pytest.fixture
def env(pg, tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(["probe", "events", "audit", "authorization", "authentication"], keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in
                                    ["probe", "events", "audit", "authorization", "authentication"]}))
    url = pg.create_database()
    settings = ServiceSettings(service_name="probe", port=0, env="test", database_url=url,
                               keys_dir=keys, services_file=services)
    apply_migrations(url, [])
    issuer = TestIssuer()
    kv = MemoryKV()
    authz = StaticAuthz({("usr_ALICE", TEN_A): {"probe.read"}, ("usr_ADMIN", None): {"platform.probe.read"}})
    pub = CapturingPublisher()
    app = create_service(settings, title="Probe", routers=[_router()], publisher=pub,
                         verifier=issuer.verifier(kv), authz=authz, kv=kv,
                         event_handlers={"probe.thing.*": _on_thing})
    _state["app"] = app
    HANDLED.clear()
    return {"app": app, "client": TestClient(app, raise_server_exceptions=False), "issuer": issuer,
            "keys": keys, "db": app.state.db, "pub": pub}


def _audits(env):
    with env["db"].transaction() as c:
        return [r[0] for r in c.execute(text(
            "select data from event_outbox where type = 'audit.recorded' order by seq"))]


def _auth(env, sub, **kw):
    return {"Authorization": "Bearer " + env["issuer"].token(sub, **kw)}


MFA = ["otp", "totp", "mfa"]


def test_unclassified_route_detected():
    app = FastAPI()

    @app.get("/v1/naked")
    def naked():
        return {}

    @app.get("/v1/dressed")
    def dressed(ctx=access(AccessClass.PUBLIC)):
        return {}

    assert unclassified_routes(app) == ["GET /v1/naked"]


def test_unclassified_route_in_included_router_detected():
    app = FastAPI()
    r = APIRouter(prefix="/v1/sub")

    @r.post("/naked")
    def naked():
        return {}

    @r.get("/dressed")
    def dressed(ctx=access(AccessClass.PUBLIC)):
        return {}

    app.include_router(r)
    assert unclassified_routes(app) == ["POST /v1/sub/naked"]


def test_service_routes_all_classified(env):
    assert unclassified_routes(env["app"]) == []


def test_openapi_has_access_extension(env):
    spec = env["client"].get("/openapi.json").json()
    assert spec["paths"]["/v1/probe/tenant"]["get"]["x-aalai-access"] == "tenant"
    assert spec["paths"]["/v1/probe/me"]["get"]["x-aalai-access"] == "self"


@pytest.mark.parametrize("path,sub,headers,status", [
    ("/v1/probe/public", None, {}, 200),
    ("/v1/probe/me", None, {}, 401),
    ("/v1/probe/me", "usr_ALICE", {}, 200),
    ("/v1/probe/platform", "usr_ALICE", {}, 403),
    ("/v1/probe/platform", "usr_ADMIN", {}, 200),
    ("/v1/probe/tenant", "usr_ALICE", {"X-AALAI-Tenant": TEN_A}, 200),
])
def test_public_self_tenant_platform_enforcement(env, path, sub, headers, status):
    h = dict(headers)
    if sub:
        h.update(_auth(env, sub, amr=MFA))
    assert env["client"].get(path, headers=h).status_code == status


def test_tenant_requires_header_and_permission(env):
    c, h = env["client"], _auth(env, "usr_ALICE")
    r = c.get("/v1/probe/tenant", headers=h)
    assert r.status_code == 400 and r.json()["error"]["code"] == "tenant_required"
    assert c.get("/v1/probe/tenant", headers={**h, "X-AALAI-Tenant": "not-a-tenant"}).status_code == 400
    assert c.get("/v1/probe/tenant", headers={**h, "X-AALAI-Tenant": TEN_B}).status_code == 403
    assert c.get("/v1/probe/tenant", headers={**h, "X-AALAI-Tenant": TEN_A}).json() == {"tenant": TEN_A}


def test_authz_outage_fails_closed():
    class DownClient:
        def post(self, *a, **k):
            raise ServiceUnavailable("upstream_unavailable", "down")

    from aalai_common.tokens import Principal
    d = ServiceAuthz(DownClient(), MemoryKV()).check(Principal(sub="usr_A"), "probe.read", TEN_A)
    assert (d.allow, d.reason) == (False, "authz_unavailable")


def test_service_authz_caches_decisions():
    calls = []

    class Client:
        def post(self, path, json=None, ctx=None):
            calls.append(json)
            return {"allow": True, "reason": "role:owner"}

    from aalai_common.tokens import Principal
    authz = ServiceAuthz(Client(), MemoryKV())
    for _ in range(3):
        assert authz.check(Principal(sub="usr_A"), "probe.read", TEN_A).allow
    assert len(calls) == 1
    # A route that opts in to application tokens asks again for one: the person's answer is not the app's.
    assert authz.check(Principal(sub="usr_A", client_id=APP), "probe.read", TEN_A).allow
    assert len(calls) == 2


def test_mutation_without_handler_audit_is_audited_by_middleware(env):
    assert env["client"].post("/v1/probe/plain", json={"name_of_thing": "x"}).status_code == 200
    (a,) = _audits(env)
    assert (a["action"], a["result"], a["actor_type"]) == ("http.POST /v1/probe/plain", "success", "anonymous")


def test_handler_audit_not_duplicated(env):
    assert env["client"].post("/v1/probe/audited", headers=_auth(env, "usr_ALICE")).status_code == 201
    assert [a["action"] for a in _audits(env)] == ["probe.thing.created"]


def test_denied_request_is_audited_as_denied(env):
    env["client"].get("/v1/probe/platform", headers=_auth(env, "usr_ALICE", amr=MFA))  # refused by authz
    env["client"].post("/v1/probe/audited")
    audits = _audits(env)
    assert [(a["result"], a["reason"]) for a in audits] == [("denied", "forbidden"), ("denied", "unauthenticated")]
    assert audits[0]["actor_id"] == "usr_ALICE"


def test_error_response_audited_with_code(env):
    assert env["client"].post("/v1/probe/conflict").status_code == 409
    (a,) = _audits(env)
    assert (a["result"], a["reason"]) == ("error", "already_exists")


def test_rfc6749_error_audited_with_its_error(env):
    """OAuth endpoints answer {"error": "<code>", ...} (RFC 6749 §5.2), not the platform envelope."""
    assert env["client"].post("/v1/probe/rfc6749-error").status_code == 400
    (a,) = _audits(env)
    assert (a["result"], a["reason"]) == ("error", "invalid_grant")


def test_malformed_json_returns_422_envelope(env):
    r = env["client"].post("/v1/probe/plain", content=b"{not json", headers={"content-type": "application/json"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    r = env["client"].post("/v1/probe/plain", content=b"\xff\xfe", headers={"content-type": "application/json"})
    assert r.status_code == 422


def test_oversized_body_413(env):
    r = env["client"].post("/v1/probe/plain", content=b"x" * (10 * 1024 * 1024 + 1),
                           headers={"content-type": "application/json"})
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_request_id_echoed(env):
    r = env["client"].get("/v1/probe/public", headers={"X-Request-ID": "abc-123"})
    assert r.headers["x-request-id"] == "abc-123"
    assert env["client"].get("/v1/probe/public", headers={"X-Request-ID": "bad id\n"}).headers["x-request-id"] != "bad id\n"


def test_internal_requires_service_token(env):
    c = env["client"]
    assert c.post("/internal/v1/probe").status_code == 401
    good = {"Authorization": "Bearer " + ServiceSigner("events", env["keys"]).token("probe")}
    assert c.post("/internal/v1/probe", headers=good).json() == {"caller": "events"}
    other = {"Authorization": "Bearer " + ServiceSigner("audit", env["keys"]).token("probe")}
    assert c.post("/internal/v1/probe", headers=other).status_code == 403
    # successful internal calls are audited by their handlers; denials always by the middleware
    audits = _audits(env)
    assert [(a["result"], a["reason"]) for a in audits] == [("denied", "unauthenticated"),
                                                           ("denied", "service_not_allowed")]
    assert (audits[1]["actor_id"], audits[1]["actor_type"]) == ("audit", "service")


def test_subscriber_is_idempotent(env):
    event = make_event("other", "probe.thing.created", {"id": "t1"})
    h = {"Authorization": "Bearer " + ServiceSigner("events", env["keys"]).token("probe")}
    for _ in range(2):
        r = env["client"].post("/internal/v1/events", json={"event": event.model_dump(mode="json")}, headers=h)
        assert r.status_code == 200
    assert HANDLED == [event.id]
    with env["db"].transaction() as c:
        assert c.execute(text("select count(*) from event_outbox where type='probe.reacted'")).scalar() == 1
    ignored = make_event("other", "unrelated.type", {})
    r = env["client"].post("/internal/v1/events", json={"event": ignored.model_dump(mode="json")}, headers=h)
    assert r.json() == {"handled": []}


def test_subscriber_rejects_non_events_caller(env):
    event = make_event("other", "probe.thing.created", {"id": "t1"})
    h = {"Authorization": "Bearer " + ServiceSigner("audit", env["keys"]).token("probe")}
    assert env["client"].post("/internal/v1/events", json={"event": event.model_dump(mode="json")}, headers=h).status_code == 403


def test_healthz_and_readyz(env):
    assert env["client"].get("/healthz").json() == {"status": "ok"}
    assert env["client"].get("/readyz").status_code == 200


def test_readyz_reports_db_down(env, pg):
    from aalai_common.db import Database
    env["app"].state.db = Database(pg.url_for("aalaipf_missing_db"))
    r = env["client"].get("/readyz")
    assert r.status_code == 503 and r.json()["checks"]["database"] == "down"


def test_lifespan_relays_outbox(env):
    with TestClient(env["app"]) as c:
        c.post("/v1/probe/plain", json={"name_of_thing": "x"})
        import time
        for _ in range(50):
            if env["pub"].events:
                break
            time.sleep(0.05)
    assert [e.type for e in env["pub"].events] == ["audit.recorded"]


def test_metrics_endpoint(env):
    env["client"].get("/v1/probe/public")
    body = env["client"].get("/metrics").text
    assert 'aalai_http_request_duration_seconds_count{' in body and 'service="probe"' in body


def test_load_settings_takes_port_from_directory(tmp_path, monkeypatch):
    from aalai_common.app import load_settings

    services = tmp_path / "services.json"
    services.write_text(json.dumps({"events": "http://127.0.0.1:9111"}))
    monkeypatch.setenv("AALAI_SERVICES_FILE", str(services))
    monkeypatch.delenv("AALAI_PORT", raising=False)
    s = load_settings("events")
    assert (s.service_name, s.port, s.host) == ("events", 9111, "127.0.0.1")
    monkeypatch.setenv("AALAI_PORT", "9500")
    assert load_settings("events").port == 9500


@pytest.mark.parametrize("path", ["/v1/probe/marker", "/v1/probe/store-text"])
def test_nul_character_is_422_not_500(env, path):
    r = env["client"].post(path, json={"marker": "a\u0000b"})
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "invalid_input"
    assert [a["reason"] for a in _audits(env)] == ["invalid_input"]


def test_unmatched_route_audit_never_records_the_raw_path(env):
    assert env["client"].post("/v1/probe/lookup/john.doe@example.com").status_code == 404
    (a,) = _audits(env)
    assert a["action"] == "http.POST unmatched"
    assert "john.doe" not in json.dumps(a)


def test_request_audit_is_written_off_the_event_loop(env, monkeypatch):
    import aalai_common.audit_middleware as mw

    writer_threads = []
    original = mw.write_event

    def spy(conn, event):
        writer_threads.append(threading.get_ident())
        return original(conn, event)

    monkeypatch.setattr(mw, "write_event", spy)
    assert env["client"].post("/v1/probe/async-plain").status_code == 200
    assert len(writer_threads) == 1
    assert writer_threads[0] != _state["loop_thread"]


def test_tenant_denial_is_recorded_against_the_targeted_tenant(env):
    r = env["client"].get("/v1/probe/tenant", headers={**_auth(env, "usr_ALICE"), "X-AALAI-Tenant": TEN_B})
    assert r.status_code == 403
    (a,) = _audits(env)
    assert (a["result"], a["tenant_id"]) == ("denied", TEN_B)


def test_platform_scope_only_in_platform_routes_and_always_audited(env):
    r = env["client"].get("/v1/probe/platform-count", headers=_auth(env, "usr_ADMIN", amr=MFA))
    assert r.status_code == 200, r.text
    (a,) = _audits(env)
    assert (a["action"], a["actor_id"], a["details"]) == ("platform.scope.used", "usr_ADMIN",
                                                         {"purpose": "probe count"})
    r = env["client"].get("/v1/probe/self-tries-platform", headers=_auth(env, "usr_ALICE"))
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "platform_scope_denied"


def test_database_transaction_cannot_open_platform_scope(env):
    with pytest.raises(TypeError):
        with env["db"].transaction(platform_scope=True):
            pass


def test_platform_route_requires_mfa_amr(env, monkeypatch):
    checks = []
    authz = env["app"].state.authz
    original = authz.check

    def spy(*args, **kwargs):
        checks.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(authz, "check", spy)
    c = env["client"]
    for claims in ({}, {"amr": ["otp"]}, {"amr": ["otp", "totp"]}):
        r = c.get("/v1/probe/platform", headers=_auth(env, "usr_ADMIN", **claims))
        assert r.status_code == 403 and r.json()["error"]["code"] == "mfa_required"
    assert checks == []  # refused before the authorization check
    assert [(a["result"], a["reason"], a["actor_id"]) for a in _audits(env)] == \
        [("denied", "mfa_required", "usr_ADMIN")] * 3
    assert c.get("/v1/probe/platform", headers=_auth(env, "usr_ADMIN", amr=MFA)).status_code == 200
    assert len(checks) == 1


def _spy_on_authz(env, monkeypatch) -> list:
    checks = []
    authz = env["app"].state.authz
    original = authz.check

    def spy(*args, **kwargs):
        checks.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(authz, "check", spy)
    return checks


def test_application_bound_token_refused_on_self_tenant_platform(env, monkeypatch):
    """A person's token held by an application (``client_id`` or ``azp`` not the subject) is not the
    person: SELF, TENANT and PLATFORM routes refuse it before anything else, MFA or not."""
    checks, c = _spy_on_authz(env, monkeypatch), env["client"]
    refused = [
        ("/v1/probe/me", _auth(env, "usr_ALICE", client_id=APP, amr=MFA)),
        ("/v1/probe/me", _auth(env, "usr_ALICE", azp=APP)),
        ("/v1/probe/tenant", {**_auth(env, "usr_ALICE", client_id=APP, azp=APP), "X-AALAI-Tenant": TEN_A}),
        ("/v1/probe/platform", _auth(env, "usr_ADMIN", client_id=APP, azp=APP, amr=MFA)),
        ("/v1/probe/platform", _auth(env, "usr_ADMIN", client_id=APP)),  # before the MFA check too
    ]
    for path, headers in refused:
        r = c.get(path, headers=headers)
        assert r.status_code == 403 and r.json()["error"]["code"] == "user_required", (path, r.text)
    assert checks == []  # authz is never asked about an application's token
    assert [(a["result"], a["reason"]) for a in _audits(env)] == [("denied", "user_required")] * len(refused)
    # The same people, with their own tokens, pass.
    assert c.get("/v1/probe/me", headers=_auth(env, "usr_ALICE")).status_code == 200
    assert c.get("/v1/probe/tenant", headers={**_auth(env, "usr_ALICE"), "X-AALAI-Tenant": TEN_A}).status_code == 200
    assert c.get("/v1/probe/platform", headers=_auth(env, "usr_ADMIN", amr=MFA)).status_code == 200


def test_route_opt_in_accepts_application_bound_token(env):
    app, c = env["app"], env["client"]

    def mine(ctx: RequestContext = access(AccessClass.SELF, application_tokens=True)):
        return {"sub": ctx.principal.sub, "client_id": ctx.principal.client_id}

    def tenant(ctx: RequestContext = access(AccessClass.TENANT, "probe.read", application_tokens=True)):
        return {"tenant": ctx.tenant_id}

    def platform(ctx: RequestContext = access(AccessClass.PLATFORM, "platform.probe.read",
                                              application_tokens=True)):
        return {"ok": True}

    for path, route in (("/v1/probe/apps/me", mine), ("/v1/probe/apps/tenant", tenant),
                        ("/v1/probe/apps/platform", platform)):
        app.add_api_route(path, route, methods=["GET"])
    assert unclassified_routes(app) == []
    bound = _auth(env, "usr_ALICE", client_id=APP)
    assert c.get("/v1/probe/apps/me", headers=bound).json() == {"sub": "usr_ALICE", "client_id": APP}
    assert c.get("/v1/probe/apps/tenant", headers={**bound, "X-AALAI-Tenant": TEN_A}).status_code == 200
    # Opting in waives only the application check: the class's own rules still hold.
    assert c.get("/v1/probe/apps/tenant", headers={**bound, "X-AALAI-Tenant": TEN_B}).status_code == 403
    admin = c.get("/v1/probe/apps/platform", headers=_auth(env, "usr_ADMIN", client_id=APP))
    assert admin.status_code == 403 and admin.json()["error"]["code"] == "mfa_required"
    assert c.get("/v1/probe/apps/platform", headers=_auth(env, "usr_ADMIN", client_id=APP, amr=MFA)).status_code == 200
    # Only routes that refuse application tokens can opt in.
    for cls in (AccessClass.PUBLIC, AccessClass.INTERNAL, AccessClass.CONSENT):
        with pytest.raises(ValueError):
            access(cls, application_tokens=True)


def test_client_own_token_is_not_application_bound(env):
    """An agent's or application's own token (client credentials: ``client_id`` = ``sub``) is the client
    itself, not a person's token held by someone else."""
    from aalai_common.tokens import Principal
    c = env["client"]
    agent, own_app = "agt_01JDDDDDDDDDDDDDDDDDDDDDDD", APP
    for sub, kind in ((agent, "agent"), (own_app, "application")):
        r = c.get("/v1/probe/me", headers=_auth(env, sub, kind=kind, client_id=sub, azp=sub))
        assert r.status_code == 200 and r.json() == {"sub": sub}, r.text
    assert not is_application_bound(Principal(sub="usr_ALICE"))
    assert not is_application_bound(Principal(sub=agent, kind="agent", client_id=agent))
    assert is_application_bound(Principal(sub="usr_ALICE", client_id=APP))
    assert is_application_bound(Principal(sub=agent, kind="agent", client_id=APP))  # another client's


class _DownKV(MemoryKV):
    def get(self, key):
        raise ConnectionError("session store unreachable")

    def set(self, key, value, ttl_s=None):
        raise ConnectionError("session store unreachable")


def test_revocation_store_down_is_503(env):
    env["app"].state.verifier = env["issuer"].verifier(_DownKV())
    r = env["client"].get("/v1/probe/me", headers=_auth(env, "usr_ALICE"))
    assert r.status_code == 503
    assert r.json()["error"]["code"] == "session_store_unavailable"


def test_load_settings_uses_settings_cls(tmp_path, monkeypatch):
    import uvicorn

    import aalai_common.app as app_module

    class ProbeSettings(ServiceSettings):
        probe_flag: str = "default"

    services = tmp_path / "services.json"
    services.write_text(json.dumps({"events": "http://127.0.0.1:9111"}))
    monkeypatch.setenv("AALAI_SERVICES_FILE", str(services))
    monkeypatch.setenv("AALAI_PROBE_FLAG", "from-env")
    monkeypatch.delenv("AALAI_PORT", raising=False)
    s = app_module.load_settings("events", ProbeSettings)
    assert (type(s), s.port, s.probe_flag) == (ProbeSettings, 9111, "from-env")
    assert type(app_module.load_settings("events")) is ServiceSettings

    built = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setattr(app_module, "configure_logging", lambda name: None)
    app_module.serve("events", built.append, ProbeSettings)
    assert [type(x) for x in built] == [ProbeSettings]
