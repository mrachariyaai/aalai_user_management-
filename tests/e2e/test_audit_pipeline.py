"""Cross-service: a mutation behind the gateway reaches the audit chain through the event broker."""
import time

import httpx
import pytest
from sqlalchemy import text

from aalai_common.ids import new_id, new_ulid

pytestmark = pytest.mark.e2e


def _poll(fn, timeout_s=10.0, interval_s=0.2):
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if result or time.monotonic() > deadline:
            return result
        time.sleep(interval_s)


def _audit(platform, where, **params):
    with platform.db("audit").transaction() as c:
        return c.execute(text(f"select * from audit_events where {where} order by seq"), params).mappings().all()


def _things(platform, markers):
    return _audit(platform, "action = 'probe.thing.created' and details->>'marker' = any(:m)", m=list(markers))


def test_mutation_reaches_audit_chain_via_gateway(platform):
    marker = new_id("mrk")
    resp = httpx.post(platform.url("gateway") + "/v1/probe/things", json={"marker": marker}, timeout=10)
    assert resp.status_code == 201, resp.text
    rows = _poll(lambda: _things(platform, [marker]))
    assert len(rows) == 1
    row = rows[0]
    assert (row["source_service"], row["result"], row["resource_type"]) == ("probe", "success", "thing")
    assert row["resource_id"] == resp.json()["id"]
    verify = httpx.get(platform.url("audit") + "/internal/v1/audit/verify",
                       headers=platform.service_headers("probe", "audit"), timeout=10)
    assert verify.status_code == 200
    assert verify.json()["ok"] is True and verify.json()["checked"] >= 1


def test_failed_mutation_audited_as_error(platform):
    rid = "e2e-fail-" + new_ulid()
    resp = httpx.post(platform.url("gateway") + "/v1/probe/fail", json={}, headers={"X-Request-ID": rid},
                      timeout=10)
    assert resp.status_code == 409
    assert resp.json()["error"] == {"code": "conflict", "message": "Probe conflict", "details": {},
                                    "request_id": rid}
    rows = _poll(lambda: _audit(platform, "request_id = :r", r=rid))
    assert [(r["action"], r["result"], r["reason"], r["source_service"]) for r in rows] == [
        ("http.POST /v1/probe/fail", "error", "conflict", "probe")]


def test_outbox_survives_events_outage(platform):
    platform.stop("events")
    markers = [new_id("mrk") for _ in range(5)]
    for m in markers:
        resp = httpx.post(platform.url("gateway") + "/v1/probe/things", json={"marker": m}, timeout=10)
        assert resp.status_code == 201, resp.text

    def held_back():
        with platform.db("probe").transaction() as c:
            return c.execute(text(
                "select count(*) from event_outbox where published_at is null and attempts > 0"
                " and data->'details'->>'marker' = any(:m)"), {"m": markers}).scalar() == 5

    assert _poll(held_back, timeout_s=5), "the probe's relay should be failing and keeping its rows"
    platform.start("events")
    rows = _poll(lambda: len(_things(platform, markers)) == 5 and _things(platform, markers), timeout_s=20)
    assert rows, "not every record reached the audit chain"
    time.sleep(2)  # any duplicate delivery would have landed by now
    assert sorted(r["details"]["marker"] for r in _things(platform, markers)) == sorted(markers)
