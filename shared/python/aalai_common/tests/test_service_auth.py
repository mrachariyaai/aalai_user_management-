import json
import time

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aalai_common.config import ServiceDirectory
from aalai_common.errors import AalaiError, ServiceUnavailable, Unauthorized, install_error_handlers
from aalai_common.http import ServiceClient
from aalai_common.service_auth import (
    ServiceKeyRegistry, ServiceSigner, ServiceVerifier, generate_service_keys, require_service,
)


@pytest.fixture
def keys(tmp_path):
    generate_service_keys(["events", "audit", "identity"], tmp_path)
    return tmp_path


@pytest.fixture
def registry(keys):
    return ServiceKeyRegistry.load(keys / "service-registry.json")


def test_keys_not_overwritten_and_private(keys):
    pem = keys / "services" / "events.key.pem"
    before = pem.read_bytes()
    generate_service_keys(["events"], keys)
    assert pem.read_bytes() == before
    assert oct(pem.stat().st_mode & 0o777) == "0o600"
    assert set(json.loads((keys / "service-registry.json").read_text())) == {"events", "audit", "identity"}


def test_token_roundtrip(keys, registry):
    token = ServiceSigner("events", keys).token("audit")
    assert ServiceVerifier("audit", registry).verify(token) == "events"


def test_wrong_audience_rejected(keys, registry):
    token = ServiceSigner("events", keys).token("identity")
    with pytest.raises(Unauthorized):
        ServiceVerifier("audit", registry).verify(token)


def test_expired_rejected(keys, registry):
    token = ServiceSigner("events", keys).token("audit", now=time.time() - 70)
    with pytest.raises(Unauthorized):
        ServiceVerifier("audit", registry).verify(token)


def test_unknown_issuer_rejected(tmp_path, registry):
    generate_service_keys(["rogue"], tmp_path / "other")
    token = ServiceSigner("rogue", tmp_path / "other").token("audit")
    with pytest.raises(Unauthorized) as e:
        ServiceVerifier("audit", registry).verify(token)
    assert e.value.code == "unknown_service"


def test_forged_issuer_rejected(tmp_path, registry):
    generate_service_keys(["events"], tmp_path / "other")
    token = ServiceSigner("events", tmp_path / "other").token("audit")  # right name, wrong key
    with pytest.raises(Unauthorized):
        ServiceVerifier("audit", registry).verify(token)


def test_require_service_allowlist(keys, registry):
    app = FastAPI()
    install_error_handlers(app)
    app.state.service_verifier = ServiceVerifier("identity", registry)

    @app.post("/internal/v1/x")
    def x(caller: str = require_service("events")):
        return {"caller": caller}

    c = TestClient(app)
    ok = c.post("/internal/v1/x", headers={"Authorization": "Bearer " + ServiceSigner("events", keys).token("identity")})
    assert ok.status_code == 200 and ok.json() == {"caller": "events"}
    denied = c.post("/internal/v1/x", headers={"Authorization": "Bearer " + ServiceSigner("audit", keys).token("identity")})
    assert denied.status_code == 403
    assert c.post("/internal/v1/x").status_code == 401


def _client(keys, handler):
    directory = ServiceDirectory({"audit": "http://audit.test"})
    return ServiceClient("audit", ServiceSigner("events", keys), directory,
                         transport=httpx.MockTransport(handler))


def test_client_signs_and_propagates_ids(keys, registry):
    seen = {}

    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200, json={"ok": True})

    class Ctx:
        request_id, trace_id = "req-1", "a" * 32

    assert _client(keys, handler).get("/internal/v1/ping", ctx=Ctx()) == {"ok": True}
    assert ServiceVerifier("audit", registry).verify(seen["authorization"].split()[1]) == "events"
    assert seen["x-request-id"] == "req-1"
    assert seen["traceparent"].startswith("00-" + "a" * 32 + "-")


def test_client_retries_get_not_post(keys):
    calls = []

    def handler(request):
        calls.append(request.method)
        return httpx.Response(503, json={"error": {"code": "busy", "message": "busy"}})

    c = _client(keys, handler)
    with pytest.raises(AalaiError):
        c.get("/x")
    assert calls.count("GET") == 3
    with pytest.raises(AalaiError):
        c.post("/x", json={})
    assert calls.count("POST") == 1


def test_client_maps_upstream_error(keys):
    def handler(request):
        return httpx.Response(404, json={"error": {"code": "thing_missing", "message": "No thing"}})

    with pytest.raises(AalaiError) as e:
        _client(keys, handler).get("/x")
    assert (e.value.status, e.value.code) == (404, "thing_missing")


def test_client_connection_failure(keys):
    def handler(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(ServiceUnavailable) as e:
        _client(keys, handler).post("/x", json={})
    assert e.value.code == "upstream_unavailable"
