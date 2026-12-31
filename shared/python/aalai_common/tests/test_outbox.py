import threading
import time

import pytest
from sqlalchemy import text

from aalai_common.context import RequestContext
from aalai_common.events import make_event, type_matches
from aalai_common.outbox import BackgroundLoop, OutboxRelay, write_event
from aalai_common.testing import CapturingPublisher, fresh_database
from aalai_common.tokens import Principal
from aalai_common.uow import unit_of_work


@pytest.fixture
def db(pg):
    d = fresh_database(pg, [])
    yield d
    d.dispose()


def _write(db, n, prefix="t"):
    with db.transaction() as c:
        for i in range(n):
            write_event(c, make_event("probe", f"{prefix}.event", {"i": i}))


def _outbox(db):
    with db.transaction() as c:
        return c.execute(text("select data->>'i', published_at is not null, attempts from event_outbox order by seq")).all()


def test_relay_publishes_in_order(db):
    _write(db, 5)
    pub = CapturingPublisher()
    assert OutboxRelay(db, pub).run_once() == 5
    assert [e.data["i"] for e in pub.events] == [0, 1, 2, 3, 4]
    assert all(row[1] for row in _outbox(db))
    assert OutboxRelay(db, pub).run_once() == 0


def test_relay_keeps_rows_until_publish_succeeds(db):
    _write(db, 3)
    pub = CapturingPublisher()
    pub.fail_times = 2
    relay = OutboxRelay(db, pub)
    assert relay.run_once() == 0
    assert relay.run_once() == 0
    assert not any(row[1] for row in _outbox(db))
    assert relay.run_once() == 3
    rows = _outbox(db)
    assert [r[0] for r in rows] == ["0", "1", "2"]
    assert all(r[1] and r[2] == 2 for r in rows)
    assert [e.data["i"] for e in pub.events] == [0, 1, 2]


def test_two_relays_do_not_double_publish(db):
    _write(db, 20)
    pub = CapturingPublisher(delay_s=0.2)
    relays = [OutboxRelay(db, pub, batch=20), OutboxRelay(db, pub, batch=20)]
    threads = [threading.Thread(target=r.run_once) for r in relays]
    [t.start() for t in threads]
    [t.join() for t in threads]
    ids = [e.id for e in pub.events]
    assert len(ids) == 20 and len(set(ids)) == 20


def _ctx(**kw):
    return RequestContext(request_id="req-1", trace_id="b" * 32, service="probe", **kw)


def test_uow_rollback_discards_events_and_audit(db):
    ctx = _ctx()
    with pytest.raises(RuntimeError):
        with unit_of_work(db, ctx) as uow:
            uow.emit("probe.thing.created", {"id": "x"})
            uow.audit("probe.thing.created", resource_type="thing", resource_id="x")
            raise RuntimeError("handler failed")
    assert _outbox(db) == []
    assert ctx.audited is False


def test_uow_sets_audited_on_commit_only(db):
    ctx = _ctx(principal=Principal(sub="usr_A", act="usr_CHILD"), tenant_id="ten_T")
    with unit_of_work(db, ctx) as uow:
        uow.emit("probe.thing.created", {"id": "x"}, subject="thing/x")
        assert ctx.audited is False
        uow.audit("probe.thing.created", resource_type="thing", resource_id="x")
    assert ctx.audited is True
    with db.transaction() as c:
        rows = c.execute(text("select type, tenant_id, data from event_outbox order by seq")).all()
    assert [r[0] for r in rows] == ["probe.thing.created", "audit.recorded"]
    audit = rows[1][2]
    assert (audit["actor_id"], audit["actor_type"], audit["on_behalf_of"]) == ("usr_A", "user", "usr_CHILD")
    assert (audit["tenant_id"], audit["request_id"], audit["source_service"]) == ("ten_T", "req-1", "probe")
    assert rows[0][1] == "ten_T"


def test_system_context_audits_as_service(db):
    ctx = RequestContext.system("events")
    with unit_of_work(db, ctx) as uow:
        uow.audit("events.dead_lettered", resource_type="delivery", resource_id="d1", result="error")
    with db.transaction() as c:
        data = c.execute(text("select data from event_outbox")).scalar()
    assert (data["actor_type"], data["actor_id"], data["result"]) == ("service", "events", "error")


def test_type_matches():
    assert type_matches("audit.recorded", "audit.recorded")
    assert type_matches("consent.*", "consent.revoked")
    assert not type_matches("consent.*", "consentx.revoked")
    assert not type_matches("consent.*", "audit.recorded")
    assert type_matches("*", "anything.at.all")


def test_background_loop_survives_exceptions():
    calls = []

    def fn():
        calls.append(1)
        raise RuntimeError("boom")

    loop = BackgroundLoop("t", fn, interval_s=0.01)
    loop.start()
    time.sleep(0.1)
    loop.stop()
    assert len(calls) >= 3


class RejectingPublisher:
    """Rejects (like the broker's 422/413) any batch holding a poison event, or any batch > max_n."""

    def __init__(self, status=422, max_n=None):
        self.events, self.status, self.max_n = [], status, max_n

    def __call__(self, events):
        from aalai_common.errors import AalaiError

        if any(e.data.get("poison") for e in events) or (self.max_n and len(events) > self.max_n):
            raise AalaiError("rejected", "rejected (test)", status=self.status)
        self.events.extend(events)


def test_rejected_event_does_not_block_the_outbox(db):
    with db.transaction() as c:
        for i in range(5):
            write_event(c, make_event("probe", "t.event", {"i": i, "poison": i == 2}))
    pub = RejectingPublisher(status=422)
    relay = OutboxRelay(db, pub)
    assert relay.run_once() == 4
    assert [e.data["i"] for e in pub.events] == [0, 1, 3, 4]
    with db.transaction() as c:
        row = c.execute(text("select published_at, rejected_at, last_error from event_outbox"
                             " where data->>'i' = '2'")).one()
    assert row.published_at is None and row.rejected_at is not None and "rejected" in row.last_error
    assert relay.run_once() == 0  # the rejected event is parked, not retried forever


def test_batch_too_large_falls_back_to_single_events(db):
    _write(db, 4)
    pub = RejectingPublisher(status=413, max_n=1)
    assert OutboxRelay(db, pub).run_once() == 4
    assert [e.data["i"] for e in pub.events] == [0, 1, 2, 3]


def test_auth_failure_keeps_every_event(db):
    """A 401/403 is a configuration problem, not a poison event: nothing may be discarded."""
    from aalai_common.errors import AalaiError

    _write(db, 3)

    def unauthorized(events):
        raise AalaiError("unauthenticated", "bad service key", status=401)

    assert OutboxRelay(db, unauthorized).run_once() == 0
    assert [(r[1], r[2]) for r in _outbox(db)] == [(False, 1)] * 3
    with db.transaction() as c:
        assert c.execute(text("select count(*) from event_outbox where rejected_at is not null")).scalar() == 0
