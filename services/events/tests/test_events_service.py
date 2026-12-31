import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_common.access import unclassified_routes
from aalai_common.config import ServiceSettings
from aalai_common.events import make_event
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.outbox import OutboxRelay
from aalai_common.service_auth import ServiceKeyRegistry, ServiceSigner, ServiceVerifier, generate_service_keys
from aalai_events import MIGRATIONS_DIR
from aalai_events.delivery import MAX_ATTEMPTS, Deliverer
from aalai_events.main import build_app

SERVICES = ["events", "audit", "consent", "probe", "authorization", "authentication"]


class Clock:
    def __init__(self):
        self.now = datetime.now(timezone.utc) + timedelta(seconds=1)

    def __call__(self):
        return self.now

    def advance(self, seconds: float):
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def env(pg, tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(SERVICES, keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in SERVICES}))
    url = pg.create_database()
    apply_migrations(url, [MIGRATIONS_DIR])
    settings = ServiceSettings(service_name="events", port=0, env="test", database_url=url,
                               keys_dir=keys, services_file=services)
    app = build_app(settings, kv=MemoryKV())
    return {"app": app, "db": app.state.db, "keys": keys,
            "client": TestClient(app, raise_server_exceptions=False)}


def _svc(env, caller):
    return {"Authorization": "Bearer " + ServiceSigner(caller, env["keys"]).token("events")}


def _subscribe(env, subscriber, types):
    return env["client"].put(f"/internal/v1/subscriptions/{subscriber}", json={"event_types": types},
                             headers=_svc(env, subscriber))


def _publish(env, caller, *events):
    return env["client"].post("/internal/v1/events:publish", headers=_svc(env, caller),
                              json={"events": [e.model_dump(mode="json") for e in events]})


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).all()


def _deliverer(env, handler, clock=None):
    app = env["app"]
    return Deliverer(app.state.db, app.state.signer, app.state.directory,
                     transport=httpx.MockTransport(handler), clock=clock or Clock())


def test_publish_is_idempotent_on_event_id(env):
    assert _subscribe(env, "audit", ["audit.*"]).status_code == 200
    ev = make_event("probe", "audit.recorded", {"action": "x"})
    first = _publish(env, "probe", ev)
    assert first.status_code == 200, first.text
    assert first.json() == {"accepted": 1, "duplicates": 0}
    assert _publish(env, "probe", ev).json() == {"accepted": 0, "duplicates": 1}
    assert len(_rows(env, "select id from events")) == 1
    assert len(_rows(env, "select event_id from deliveries")) == 1


def test_publish_creates_deliveries_for_matching_subscriptions_only(env):
    _subscribe(env, "audit", ["audit.*"])
    _subscribe(env, "consent", ["consent.*"])
    ev = make_event("probe", "audit.recorded", {"action": "x"})
    _publish(env, "probe", ev)
    rows = _rows(env, "select subscriber, status, attempts from deliveries where event_id = :e", e=ev.id)
    assert [(r.subscriber, r.status, r.attempts) for r in rows] == [("audit", "pending", 0)]


def test_publish_rejects_foreign_source(env):
    forged = make_event("consent", "consent.granted", {"grant": "g1"})
    resp = _publish(env, "probe", forged)
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "source_mismatch"
    assert _rows(env, "select id from events") == []


def test_publish_requires_service_token(env):
    resp = env["client"].post("/internal/v1/events:publish", json={"events": []})
    assert resp.status_code == 401


def test_subscription_put_requires_same_caller(env):
    c = env["client"]
    assert c.put("/internal/v1/subscriptions/audit", json={"event_types": ["audit.*"]}).status_code == 401
    other = c.put("/internal/v1/subscriptions/audit", json={"event_types": ["audit.*"]},
                  headers=_svc(env, "probe"))
    assert other.status_code == 403
    assert other.json()["error"]["code"] == "subscriber_mismatch"
    ok = _subscribe(env, "audit", ["audit.*"])
    assert ok.status_code == 200
    assert ok.json() == {"subscriber": "audit", "event_types": ["audit.*"]}
    _subscribe(env, "audit", ["audit.recorded", "consent.*"])
    assert _rows(env, "select event_types from subscriptions")[0].event_types == ["audit.recorded", "consent.*"]


@pytest.mark.parametrize("types", [["audit.**"], ["Audit.Recorded"], [""], ["a b"]])
def test_subscription_rejects_invalid_patterns(env, types):
    assert _subscribe(env, "audit", types).status_code == 422


def test_delivery_success_marks_delivered(env):
    _subscribe(env, "audit", ["audit.*"])
    ev = make_event("probe", "audit.recorded", {"action": "x"})
    _publish(env, "probe", ev)
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        return httpx.Response(200, json={"handled": ["h"]})

    assert _deliverer(env, handler).run_once() == 1
    assert len(seen) == 1
    req = seen[0]
    assert str(req.url) == "http://audit.test/internal/v1/events"
    assert json.loads(req.content)["event"]["id"] == ev.id
    registry = ServiceKeyRegistry.load(env["keys"] / "service-registry.json")
    token = req.headers["authorization"].removeprefix("Bearer ")
    assert ServiceVerifier("audit", registry).verify(token) == "events"
    row = _rows(env, "select status, attempts, delivered_at from deliveries")[0]
    assert row.status == "delivered" and row.delivered_at is not None
    assert _deliverer(env, handler).run_once() == 0


REJECTED = {"error": {"code": "invalid_event", "message": "rejected"}}


def test_rejected_delivery_backs_off_and_dead_letters_after_8(env):
    _subscribe(env, "audit", ["audit.*"])
    _publish(env, "probe", make_event("probe", "audit.recorded", {"action": "x"}))
    clock = Clock()
    calls = []

    def rejects(request):
        calls.append(clock())
        return httpx.Response(422, json=REJECTED)

    d = _deliverer(env, rejects, clock)
    waits = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        assert d.run_once() == 1
        row = _rows(env, "select status, attempts, next_attempt_at, last_error from deliveries")[0]
        assert row.attempts == attempt
        assert "invalid_event" in row.last_error
        if attempt < MAX_ATTEMPTS:
            assert row.status == "pending"
            wait = (row.next_attempt_at - clock()).total_seconds()
            waits.append(round(wait))
            clock.advance(wait - 0.5)
            assert d.run_once() == 0  # not due yet
            clock.advance(0.5)
        else:
            assert row.status == "dead"
    assert waits == [2, 4, 8, 16, 32, 64, 128]
    assert len(calls) == MAX_ATTEMPTS
    clock.advance(10_000)
    assert d.run_once() == 0


@pytest.mark.parametrize("outage", [
    lambda r: httpx.Response(503, json={"error": {"code": "unavailable", "message": "down"}}),
    lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused")),
])
def test_outage_never_dead_letters_and_backoff_caps_at_600s(env, outage):
    """Spec §5.7: no write is silent, even while audit is down - so an outage only delays."""
    _subscribe(env, "audit", ["audit.*"])
    _publish(env, "probe", make_event("probe", "audit.recorded", {"action": "x"}))
    clock = Clock()
    d = _deliverer(env, outage, clock)
    for _ in range(20):
        assert d.run_once() == 1
        clock.advance(600)
    row = _rows(env, "select status, attempts, next_attempt_at from deliveries")[0]
    assert (row.status, row.attempts) == ("pending", 20)
    assert (row.next_attempt_at - (clock() - timedelta(seconds=600))).total_seconds() == 600
    assert _dead_letters(env) == []  # nothing dead-lettered
    ok = _deliverer(env, lambda r: httpx.Response(200, json={"handled": []}), clock)
    assert ok.run_once() == 1
    assert _rows(env, "select status from deliveries")[0].status == "delivered"


def test_one_publish_batch_is_delivered_in_order(env):
    _subscribe(env, "audit", ["audit.*"])
    _publish(env, "probe", *[make_event("probe", "audit.recorded", {"i": i}) for i in range(60)])
    order = []

    def handler(request):
        order.append(json.loads(request.content)["event"]["data"]["i"])
        return httpx.Response(200, json={"handled": []})

    d = _deliverer(env, handler)
    while d.run_once():
        pass
    assert order == list(range(60))


def test_retrying_event_is_not_overtaken_by_later_events(env):
    _subscribe(env, "consent", ["consent.*"])
    granted = make_event("consent", "consent.granted", {"grant": "g1"})
    revoked = make_event("consent", "consent.revoked", {"grant": "g1"})
    _publish(env, "consent", granted, revoked)
    clock = Clock()
    seen, state = [], {"up": False}

    def flaky(request):
        if not state["up"]:
            return httpx.Response(503)
        seen.append(json.loads(request.content)["event"]["type"])
        return httpx.Response(200, json={"handled": []})

    d = _deliverer(env, flaky, clock)
    assert d.run_once() == 1  # granted fails; revoked must wait behind it
    clock.advance(1)
    assert d.run_once() == 0
    state["up"] = True
    clock.advance(5)
    d.run_once()
    assert seen == ["consent.granted", "consent.revoked"]


def test_hung_subscriber_does_not_hold_up_others(env):
    _subscribe(env, "consent", ["probe.*"])
    _subscribe(env, "audit", ["probe.*"])
    _publish(env, "probe", *[make_event("probe", "probe.thing", {"i": i}) for i in range(3)])
    calls = {"consent": 0, "audit": 0}

    def handler(request):
        host = request.url.host.removesuffix(".test")
        calls[host] += 1
        if host == "consent":
            raise httpx.ReadTimeout("hung")
        return httpx.Response(200, json={"handled": []})

    assert _deliverer(env, handler).run_once() == 4
    assert calls == {"consent": 1, "audit": 3}  # one timeout, not one per queued event
    status = {(r.subscriber, r.status) for r in _rows(env, "select subscriber, status from deliveries")}
    assert status == {("consent", "pending"), ("audit", "delivered")}


def test_each_delivery_commits_on_its_own(env):
    """No transaction spans several HTTP posts: an earlier success is visible during a later post."""
    _subscribe(env, "audit", ["audit.*"])
    first, second = (make_event("probe", "audit.recorded", {"i": i}) for i in range(2))
    _publish(env, "probe", first, second)
    seen_status = []

    def handler(request):
        if json.loads(request.content)["event"]["id"] == second.id:
            seen_status.append(_rows(env, "select status from deliveries where event_id = :e", e=first.id)[0].status)
        return httpx.Response(200, json={"handled": []})

    assert _deliverer(env, handler).run_once() == 2
    assert seen_status == ["delivered"]


def test_audit_subscription_exists_before_audit_registers(env):
    rows = _rows(env, "select subscriber, event_types from subscriptions")
    assert [(r.subscriber, r.event_types) for r in rows] == [("audit", ["audit.recorded"])]
    ev = make_event("probe", "audit.recorded", {"action": "x"})
    _publish(env, "probe", ev)
    assert [r.subscriber for r in _rows(env, "select subscriber from deliveries where event_id = :e", e=ev.id)] == ["audit"]


def test_subscription_change_is_audited(env):
    _subscribe(env, "consent", ["consent.*"])
    (a,) = _outbox_audits(env)
    assert a["action"] == "events.subscription.updated"
    assert (a["actor_id"], a["actor_type"]) == ("consent", "service")
    assert (a["resource_type"], a["resource_id"]) == ("subscription", "consent")
    assert a["details"] == {"event_types": ["consent.*"]}


def test_denied_internal_call_is_audited(env):
    assert env["client"].post("/internal/v1/events:publish", json={"events": []}).status_code == 401
    (a,) = _outbox_audits(env)
    assert (a["result"], a["reason"]) == ("denied", "unauthenticated")


def _kill(env, handler_status=422):
    clock = Clock()
    d = _deliverer(env, lambda r: httpx.Response(handler_status), clock)
    for _ in range(MAX_ATTEMPTS):
        d.run_once()
        clock.advance(1_000)


def _outbox_audits(env):
    return [r.data for r in _rows(env, "select data from event_outbox where type = 'audit.recorded' order by seq")]


def _dead_letters(env):
    return [a for a in _outbox_audits(env) if a["action"] == "events.dead_lettered"]


def test_dead_letter_is_audited(env):
    _subscribe(env, "audit", ["audit.*"])
    _subscribe(env, "consent", ["consent.*"])
    ev = make_event("consent", "consent.granted", {"grant": "g1"})
    _publish(env, "consent", ev)
    _kill(env)
    audits = _dead_letters(env)
    assert len(audits) == 1
    a = audits[0]
    assert a["action"] == "events.dead_lettered"
    assert a["source_service"] == "events" and a["actor_type"] == "service" and a["actor_id"] == "events"
    assert a["result"] == "error"
    assert a["resource_type"] == "event" and a["resource_id"] == ev.id
    assert a["details"] == {"event_type": "consent.granted", "subscriber": "consent", "attempts": MAX_ATTEMPTS}


def test_dead_letter_of_a_dead_letter_audit_is_not_re_audited(env):
    """While audit refuses them, its dead-letter notices must not breed further notices forever."""
    # audit's subscription to audit.recorded is seeded by the migration
    _publish(env, "consent", make_event("consent", "audit.recorded", {"action": "consent.granted"}))
    _kill(env)
    assert len(_dead_letters(env)) == 1  # the first notice
    OutboxRelay(env["db"], env["app"].state.publisher).run_once()  # notice -> local events table
    _kill(env)
    assert len(_dead_letters(env)) == 1  # its own dead letter is logged, not audited again


def test_local_publisher_stores_events_without_http(env):
    _publish(env, "consent", make_event("consent", "consent.granted", {"grant": "g1"}))
    _subscribe(env, "consent", ["consent.*"])
    _publish(env, "consent", make_event("consent", "consent.granted", {"grant": "g2"}))
    _kill(env)
    assert OutboxRelay(env["db"], env["app"].state.publisher).run_once() == 2  # subscription audit + notice
    notice = _rows(env, "select id, source, type from events where source = 'events'"
                        " and data->>'action' = 'events.dead_lettered'")
    assert [(r.source, r.type) for r in notice] == [("events", "audit.recorded")]
    rows = _rows(env, "select subscriber, status from deliveries where event_id = :e", e=notice[0].id)
    assert [(r.subscriber, r.status) for r in rows] == [("audit", "pending")]


def test_unknown_subscriber_is_a_failed_attempt(env):
    _subscribe(env, "probe", ["probe.*"])
    with env["db"].transaction() as c:  # a subscriber the directory no longer lists
        c.execute(text("insert into subscriptions (subscriber, event_types) values ('gone', '{probe.*}')"))
    _publish(env, "probe", make_event("probe", "probe.thing", {}))
    _deliverer(env, lambda r: httpx.Response(200)).run_once()
    rows = {r.subscriber: r for r in _rows(env, "select subscriber, status, attempts, last_error from deliveries")}
    assert rows["probe"].status == "delivered"
    assert rows["gone"].status == "pending" and rows["gone"].attempts == 1
    assert "unknown_subscriber" in rows["gone"].last_error


def test_all_routes_classified(env):
    assert unclassified_routes(env["app"]) == []
