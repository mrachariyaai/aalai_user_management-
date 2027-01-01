import json

import httpx
import pytest
from fastapi.testclient import TestClient

from aalai_common.config import ServiceSettings
from aalai_common.kv import MemoryKV
from aalai_gateway.main import GatewaySettings, build_app
from aalai_gateway.routes import ROUTES, resolve

UPSTREAMS = sorted({svc for _, svc in ROUTES} | {"gateway", "probe"})
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0  # start of a 60 s window

    def __call__(self):
        return self.now


class Upstreams:
    """Fake upstream services: records every request; per-host behaviour is overridable."""

    def __init__(self):
        self.seen: list[httpx.Request] = []
        self.behaviour = {}

    def __call__(self, request: httpx.Request):
        self.seen.append(request)
        host = request.url.host.removesuffix(".test")
        if host in self.behaviour:
            return self.behaviour[host](request)
        return httpx.Response(200, json={"service": host, "path": request.url.path})


@pytest.fixture
def env(tmp_path):
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in UPSTREAMS}))
    settings = ServiceSettings(service_name="gateway", port=0, env="test", services_file=services,
                               keys_dir=tmp_path / "keys")
    upstreams, clock = Upstreams(), Clock()
    app = build_app(settings, gateway=GatewaySettings(extra_routes=[("/v1/probe", "probe")]),
                    kv=MemoryKV(), transport=httpx.MockTransport(upstreams), clock=clock)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield {"client": client, "up": upstreams, "clock": clock, "app": app}


def test_longest_prefix_wins(env):
    assert resolve("/v1/users/register") == "authentication"
    assert resolve("/v1/users/me") == "user-profile"
    assert resolve("/v1/users") == "user-profile"
    assert resolve("/v1/usersfoo") is None
    assert resolve("/v1/roles/r1") == "authorization"
    assert resolve("/v1/r/abc") == "universal-access"
    assert resolve("/v1/rx") is None
    assert resolve("/id/usr_1") == "identity"
    assert resolve("/v1/consents:search") == "consent"
    assert resolve("/.well-known/jwks.json") == "authentication"
    assert resolve("/.well-known/did.json") == "identity"
    resp = env["client"].get("/v1/users/me?a=1&b=two")
    assert resp.status_code == 200
    assert resp.json() == {"service": "user-profile", "path": "/v1/users/me"}
    assert env["up"].seen[-1].url.query == b"a=1&b=two"
    assert env["client"].post("/v1/users/register", json={"x": 1}).json()["service"] == "authentication"
    assert json.loads(env["up"].seen[-1].content) == {"x": 1}


def test_dependents_routes_reach_user_profile(env):
    """Dependents and family delegates live under /v1/users/me; identity has no dependents route (P14)."""
    assert resolve("/v1/users/me/dependents") == "user-profile"
    assert resolve("/v1/users/me/dependents/dep_1") == "user-profile"
    assert resolve("/v1/users/me/delegations:accept") == "user-profile"
    assert resolve("/v1/dependents") is None
    assert resolve("/v1/dependents/dep_1") is None
    resp = env["client"].post("/v1/users/me/dependents", json={"display_name": "x"},
                              headers={"Idempotency-Key": "tap-1"})
    assert resp.json() == {"service": "user-profile", "path": "/v1/users/me/dependents"}
    assert env["up"].seen[-1].headers["idempotency-key"] == "tap-1"  # relayed, for the double-tap check
    assert env["client"].patch("/v1/users/me/dependents/dep_1", json={}).json()["service"] == "user-profile"
    seen = len(env["up"].seen)
    gone = env["client"].get("/v1/dependents")
    assert gone.status_code == 404 and gone.json()["error"]["code"] == "not_found"
    assert len(env["up"].seen) == seen


def test_every_method_reaches_the_owning_service(env):
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        resp = env["client"].request(method, "/v1/auth/identifiers/idc_1")
        assert resp.json() == {"service": "authentication", "path": "/v1/auth/identifiers/idc_1"}, method
        assert env["up"].seen[-1].method == method


def test_extra_routes_are_added(env):
    assert env["client"].get("/v1/probe/ping").json() == {"service": "probe", "path": "/v1/probe/ping"}


def test_extra_routes_from_env(monkeypatch):
    monkeypatch.setenv("AALAI_GATEWAY_EXTRA_ROUTES", '[["/v1/probe", "probe"]]')
    monkeypatch.setenv("AALAI_GATEWAY_CORS_ORIGINS", '["https://portal.example"]')
    gw = GatewaySettings()
    assert gw.extra_routes == [("/v1/probe", "probe")]
    assert gw.cors_origins == ["https://portal.example"]


def test_unknown_extra_route_service_rejected(tmp_path):
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in UPSTREAMS}))
    settings = ServiceSettings(service_name="gateway", port=0, services_file=services)
    with pytest.raises(ValueError, match="nowhere"):
        build_app(settings, gateway=GatewaySettings(extra_routes=[("/v1/x", "nowhere")]), kv=MemoryKV())


def test_unknown_prefix_404(env):
    resp = env["client"].get("/v2/anything")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "not_found"
    assert env["up"].seen == []


@pytest.mark.parametrize("path", ["/internal/v1/events:publish", "/v1/events/internal/x", "/INTERNAL/v1/x",
                                  "/v1/users/%2e%2e/%2e%2e/internal/v1/audit/verify", "/v1/users/%2e%2e/x",
                                  "/v1/users/%2e/me", "/v1/users/%2E%2E/me"])
def test_internal_paths_blocked(env, path):
    resp = env["client"].post(path, json={})
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "not_found"
    assert env["up"].seen == []


def test_spoofed_internal_headers_stripped(env):
    env["client"].get("/v1/users/me", headers={
        "X-AALAI-Service-Caller": "audit", "X-AALAI-Internal-Token": "x", "x-aalai-service": "events",
        "X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", "Forwarded": "for=6.6.6.6",
        "Authorization": "Bearer tok", "X-AALAI-Tenant": "ten_01JAAAAAAAAAAAAAAAAAAAAAAA", "X-Custom": "ok",
        "Connection": "keep-alive, X-Drop-Me", "X-Drop-Me": "1", "TE": "trailers"})
    h = env["up"].seen[-1].headers
    assert not [k for k in h if k.lower().startswith(("x-aalai-service", "x-aalai-internal"))]
    assert h["x-forwarded-for"] == "testclient"
    assert "x-real-ip" not in h and "forwarded" not in h
    assert "x-drop-me" not in h and "te" not in h
    assert h["authorization"] == "Bearer tok"
    assert h["x-aalai-tenant"] == "ten_01JAAAAAAAAAAAAAAAAAAAAAAA"
    assert h["x-custom"] == "ok"
    assert h["host"] == "user-profile.test"


def test_request_id_propagated(env):
    c, up = env["client"], env["up"]
    resp = c.get("/v1/users/me", headers={"X-Request-ID": "req-abc.123",
                                          "traceparent": f"00-{TRACE}-00f067aa0ba902b7-01"})
    assert up.seen[-1].headers["x-request-id"] == "req-abc.123"
    assert up.seen[-1].headers["traceparent"].startswith(f"00-{TRACE}-")
    assert resp.headers.get_list("x-request-id") == ["req-abc.123"]
    resp = c.get("/v1/users/me")
    generated = resp.headers["x-request-id"]
    assert generated and up.seen[-1].headers["x-request-id"] == generated
    assert c.get("/v2/nope", headers={"X-Request-ID": "r-404"}).json()["error"]["request_id"] == "r-404"


def test_response_streamed_back_with_upstream_headers(env):
    def created(request):
        return httpx.Response(201, content=b"chunk-1|chunk-2", headers=[
            ("content-type", "text/plain"), ("x-upstream", "1"), ("set-cookie", "a=1"),
            ("set-cookie", "b=2"), ("x-request-id", "upstream-own"), ("connection", "close")])

    env["up"].behaviour["consent"] = created
    resp = env["client"].post("/v1/consents", content=b"payload")
    assert resp.status_code == 201
    assert resp.content == b"chunk-1|chunk-2"
    assert resp.headers["x-upstream"] == "1"
    assert resp.headers.get_list("set-cookie") == ["a=1", "b=2"]
    ids = resp.headers.get_list("x-request-id")
    assert len(ids) == 1 and ids[0] != "upstream-own"
    assert env["up"].seen[-1].content == b"payload"


def test_non_ascii_request_header_is_relayed_not_500(env):
    resp = env["client"].get("/v1/consents", headers=[(b"x-test", "é".encode())])
    assert resp.status_code == 200, resp.text
    assert dict(env["up"].seen[-1].headers.raw)[b"x-test"] == "é".encode()


def _asgi_get(app, path: str) -> list[dict]:
    """Call the app directly: the test client cannot receive non-ASCII response headers."""
    import anyio

    async def run():
        sent, done, requested = [], anyio.Event(), []

        async def receive():
            if not requested:
                requested.append(1)
                return {"type": "http.request", "body": b"", "more_body": False}
            await done.wait()  # the client stays connected until the response is complete
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                done.set()

        await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
                   "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
                   "headers": [(b"host", b"testserver")], "client": ("127.0.0.1", 50000),
                   "server": ("testserver", 80), "root_path": ""}, receive, send)
        return sent

    return anyio.run(run)


def test_non_ascii_response_header_is_relayed_not_500(env):
    env["up"].behaviour["consent"] = lambda r: httpx.Response(
        200, content=b"ok", headers=[(b"x-upstream-name", "Zoë".encode())])
    start = next(m for m in _asgi_get(env["app"], "/v1/consents") if m["type"] == "http.response.start")
    assert start["status"] == 200
    assert dict(start["headers"])[b"x-upstream-name"] == "Zoë".encode()


def test_upstream_down_503_envelope(env):
    def refuse(request):
        raise httpx.ConnectError("connection refused")

    env["up"].behaviour["user-profile"] = refuse
    resp = env["client"].get("/v1/users/me", headers={"X-Request-ID": "r-503"})
    assert resp.status_code == 503
    err = resp.json()["error"]
    assert err["code"] == "service_unavailable" and err["request_id"] == "r-503"
    assert err["details"] == {"service": "user-profile"}


def test_upstream_timeout_504(env):
    def slow(request):
        raise httpx.ReadTimeout("timed out")

    env["up"].behaviour["user-profile"] = slow
    resp = env["client"].get("/v1/users/me")
    assert resp.status_code == 504
    assert resp.json()["error"]["code"] == "upstream_timeout"


def test_upstream_timeout_is_30s(env):
    assert env["app"].state.http.timeout.read == 30.0


def test_rate_limit_otp_20_per_minute(env):
    c, clock = env["client"], env["clock"]
    for _ in range(20):
        assert c.post("/v1/auth/otp/send", json={}).status_code == 200
    blocked = c.post("/v1/auth/otp/verify", json={})
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "rate_limited"
    assert 1 <= int(blocked.headers["retry-after"]) <= 60
    assert c.get("/v1/users/me").status_code == 200  # only the OTP bucket is exhausted
    clock.now += 60
    assert c.post("/v1/auth/otp/send", json={}).status_code == 200


def test_rate_limit_overall_300_per_minute(env):
    c = env["client"]
    for _ in range(300):
        assert c.get("/v1/users/me").status_code == 200
    assert c.get("/v1/businesses").status_code == 429
    assert c.get("/healthz").status_code == 200  # health checks are never limited


def test_rate_limit_ignores_client_forwarded_for(env):
    c = env["client"]
    for i in range(20):
        c.post("/v1/auth/otp/send", json={}, headers={"X-Forwarded-For": f"10.0.0.{i}"})
    assert c.post("/v1/auth/otp/send", json={}, headers={"X-Forwarded-For": "10.9.9.9"}).status_code == 429


# The two limits are gateway settings: (the request each one counts, its default).
RATE_LIMITS = {"rate_limit_otp": (("POST", "/v1/auth/otp/send"), 20), "rate_limit_all": (("GET", "/v1/users/me"), 300)}


def _gateway(tmp_path, env_name: str, gateway: GatewaySettings | None):
    """The gateway as ``main`` builds it in ``env_name``: with ``gateway=None`` its settings come from the
    environment."""
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in UPSTREAMS}))
    settings = ServiceSettings(service_name="gateway", port=0, env=env_name, services_file=services,
                               keys_dir=tmp_path / "keys")
    return build_app(settings, gateway=gateway, kv=MemoryKV(), transport=httpx.MockTransport(Upstreams()),
                     clock=Clock())


def test_rate_limits_are_settings_with_the_defaults(monkeypatch):
    assert (GatewaySettings().rate_limit_all, GatewaySettings().rate_limit_otp) == (300, 20)
    monkeypatch.setenv("AALAI_GATEWAY_RATE_LIMIT_ALL", "10000")
    monkeypatch.setenv("AALAI_GATEWAY_RATE_LIMIT_OTP", "1000")
    assert (GatewaySettings().rate_limit_all, GatewaySettings().rate_limit_otp) == (10000, 1000)


@pytest.mark.parametrize("env_name", ["dev", "test"])
@pytest.mark.parametrize("setting, limit", [("rate_limit_otp", 25), ("rate_limit_all", 7)])
def test_rate_limits_can_change_outside_prod(tmp_path, env_name, setting, limit):
    (method, path), _ = RATE_LIMITS[setting]
    with TestClient(_gateway(tmp_path, env_name, GatewaySettings(**{setting: limit})),
                    raise_server_exceptions=False) as c:
        for _ in range(limit):
            assert c.request(method, path, json={}).status_code == 200
        refused = c.request(method, path, json={})
        assert refused.status_code == 429 and refused.json()["error"]["code"] == "rate_limited"


@pytest.mark.parametrize("setting", RATE_LIMITS)
def test_prod_refuses_a_changed_rate_limit(tmp_path, setting):
    _, default = RATE_LIMITS[setting]
    for value in (default * 50, default - 1):
        with pytest.raises(ValueError, match=f"AALAI_GATEWAY_{setting.upper()}"):
            _gateway(tmp_path, "prod", GatewaySettings(**{setting: value}))


def test_prod_refuses_a_rate_limit_changed_in_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AALAI_GATEWAY_RATE_LIMIT_OTP", "1000")  # as the E2E stack sets it
    with pytest.raises(ValueError, match="AALAI_GATEWAY_RATE_LIMIT_OTP"):
        _gateway(tmp_path, "prod", None)


def test_prod_runs_the_default_rate_limits(tmp_path):
    with TestClient(_gateway(tmp_path, "prod", GatewaySettings(rate_limit_otp=20)),  # the default, named: accepted
                    raise_server_exceptions=False) as c:
        for _ in range(20):
            assert c.post("/v1/auth/otp/send", json={}).status_code == 200
        assert c.post("/v1/auth/otp/send", json={}).status_code == 429


def test_cors_allows_portal_origins_only(env):
    c = env["client"]
    for origin in ["http://localhost:3100", "http://localhost:3103", "http://127.0.0.1:3101"]:
        pre = c.options("/v1/users/me", headers={"Origin": origin, "Access-Control-Request-Method": "POST",
                                                  "Access-Control-Request-Headers": "authorization,x-aalai-tenant"})
        assert pre.status_code == 200
        assert pre.headers["access-control-allow-origin"] == origin
        assert pre.headers["access-control-allow-credentials"] == "true"
    for origin in ["http://localhost:3104", "https://evil.example", "http://localhost:3100.evil.example"]:
        pre = c.options("/v1/users/me", headers={"Origin": origin, "Access-Control-Request-Method": "POST"})
        assert "access-control-allow-origin" not in pre.headers
        simple = c.get("/v1/users/me", headers={"Origin": origin})
        assert "access-control-allow-origin" not in simple.headers
    ok = c.get("/v1/users/me", headers={"Origin": "http://localhost:3102"})
    assert ok.headers["access-control-allow-origin"] == "http://localhost:3102"
    assert "x-request-id" in ok.headers["access-control-expose-headers"].lower()
    assert env["up"].seen and all(r.method != "OPTIONS" for r in env["up"].seen)


def test_body_limit_413(env):
    resp = env["client"].post("/v1/consents", content=b"x" * (10 * 1024 * 1024 + 1))
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "payload_too_large"
    assert env["up"].seen == []


def test_chunked_body_over_limit_413(env):
    def chunks():
        for _ in range(11):
            yield b"x" * (1024 * 1024)

    resp = env["client"].post("/v1/consents", content=chunks())
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "payload_too_large"
    assert env["up"].seen == []


def test_healthz_and_readyz(env):
    c = env["client"]
    assert c.get("/healthz").json() == {"status": "ok"}

    def down(request):
        raise httpx.ConnectError("refused")

    env["up"].behaviour["audit"] = down
    ready = c.get("/readyz")
    assert ready.status_code == 200
    services = ready.json()["services"]
    assert services["audit"] == "down"
    assert services["user-profile"] == "up" and services["probe"] == "up"
    assert "gateway" not in services
    assert {r.url.path for r in env["up"].seen} == {"/healthz"}
