import json
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from aalai_common.access import unclassified_routes
from aalai_common.audit import AuditRecord, audit_event
from aalai_common.config import REPO_ROOT, ServiceSettings
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.outbox import OutboxRelay
from aalai_common.service_auth import ServiceSigner, generate_service_keys
from aalai_common.testing import TestIssuer
from aalai_audit import MIGRATIONS_DIR
from aalai_audit.chain import GENESIS, append, canonical_hash, verify_chain
from aalai_audit.main import build_app

SERVICES = ["audit", "events", "probe", "authorization", "authentication"]


@pytest.fixture
def env(pg, tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(SERVICES, keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in SERVICES}))
    url = pg.create_database()
    apply_migrations(url, [MIGRATIONS_DIR])
    settings = ServiceSettings(service_name="audit", port=0, env="test", database_url=url,
                               keys_dir=keys, services_file=services)
    issuer = TestIssuer()
    kv = MemoryKV()
    app = build_app(settings, kv=kv, verifier=issuer.verifier(kv))
    return {"app": app, "db": app.state.db, "keys": keys, "issuer": issuer, "url": url,
            "client": TestClient(app, raise_server_exceptions=False)}


def _rec(actor="usr_ALICE", action="probe.thing.created", source="probe", **kw) -> AuditRecord:
    return AuditRecord(source_service=source, actor_id=actor, actor_type="user", action=action,
                       resource_type="thing", resource_id="t1", **kw)


def _append(env, record):
    with env["db"].transaction() as c:
        return append(c, record)


def _verify(env, start_seq=1):
    with env["db"].transaction() as c:
        return verify_chain(c, start_seq)


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).all()


def test_canonical_hash_is_sha256_of_prev_and_sorted_compact_json():
    import hashlib

    record = {"b": 1, "a": {"y": [1, 2], "x": "é"}}
    expected = hashlib.sha256(
        (GENESIS + json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)).encode()).hexdigest()
    assert GENESIS == "0" * 64
    assert canonical_hash(GENESIS, record) == expected


def test_append_builds_valid_chain(env):
    seqs = [_append(env, _rec(details={"n": i})) for i in range(5)]
    assert seqs == sorted(seqs) and None not in seqs
    rows = _rows(env, "select seq, prev_hash, hash from audit_events order by seq")
    assert rows[0].prev_hash == GENESIS
    for prev, cur in zip(rows, rows[1:]):
        assert cur.prev_hash == prev.hash
    assert _verify(env) == (True, 5, None)
    assert _verify(env, start_seq=seqs[2]) == (True, 3, None)


def test_chain_survives_session_timezone(env, pg):
    """Hashes must not depend on the timezone a connection reads timestamps in."""
    _append(env, _rec(occurred_at=datetime(2026, 12, 31, 23, 59, 59, 123456, tzinfo=timezone(timedelta(hours=5, minutes=30)))))
    _append(env, _rec())
    with env["db"].transaction() as c:
        c.execute(text("set local timezone = 'America/New_York'"))
        assert verify_chain(c) == (True, 2, None)


def test_chain_survives_jsonb_number_normalisation(env):
    """jsonb rewrites some numbers (1e20 reads back as an integer); that must not look like tampering."""
    _append(env, _rec(details={"big": 1e20, "half": 0.5, "neg": -0.0, "deep": [{"n": 1.0}]}))
    assert _verify(env) == (True, 1, None)


def test_duplicate_id_ignored(env):
    rec = _rec()
    assert _append(env, rec) is not None
    assert _append(env, rec) is None
    assert len(_rows(env, "select seq from audit_events")) == 1


@pytest.mark.parametrize("sql", ["update audit_events set action = 'x'", "delete from audit_events",
                                 "truncate audit_events"])
def test_update_and_delete_rejected(env, sql):
    _append(env, _rec())
    with pytest.raises(DBAPIError, match="append-only"):
        with env["db"].transaction() as c:
            c.execute(text(sql))
    assert len(_rows(env, "select seq from audit_events")) == 1


def test_tamper_detected(env):
    seqs = [_append(env, _rec(details={"n": i})) for i in range(4)]
    with env["db"].transaction() as c:
        c.execute(text("alter table audit_events disable trigger audit_events_append_only"))
        c.execute(text("update audit_events set actor_id = 'usr_MALLORY' where seq = :s"), {"s": seqs[2]})
        c.execute(text("alter table audit_events enable trigger audit_events_append_only"))
    assert _verify(env) == (False, 3, seqs[2])


def test_concurrent_ingest_keeps_chain_valid(env):
    errors = []

    def worker(t):
        try:
            for i in range(10):
                _append(env, _rec(details={"thread": t, "i": i}))
        except Exception as e:  # pragma: no cover - surfaced by the assert below
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert _verify(env) == (True, 200, None)


def _deliver(env, event):
    token = ServiceSigner("events", env["keys"]).token("audit")
    return env["client"].post("/internal/v1/events", json={"event": event.model_dump(mode="json")},
                              headers={"Authorization": "Bearer " + token})


def test_subscriber_appends_delivered_records_once(env):
    event = audit_event(_rec())
    first = _deliver(env, event)
    assert first.status_code == 200, first.text
    assert first.json()["handled"]
    assert _deliver(env, event).json() == {"handled": []}
    rows = _rows(env, "select id, source_service from audit_events")
    assert [(r.id, r.source_service) for r in rows] == [(event.data["id"], "probe")]


def test_record_attributed_to_another_service_rejected(env):
    event = audit_event(_rec(source="consent"))
    event.source = "probe"
    assert _deliver(env, event).status_code == 422
    assert _rows(env, "select seq from audit_events") == []


def test_subscribes_to_audit_recorded(env):
    assert env["app"].state.subscriptions == ["audit.recorded"]


def test_own_audit_records_are_appended_locally(env):
    assert env["client"].get("/v1/audit/events").status_code == 401  # request audit -> own outbox
    assert OutboxRelay(env["db"], env["app"].state.publisher).run_once() == 1
    rows = _rows(env, "select source_service, action, result from audit_events")
    assert [(r.source_service, r.result) for r in rows] == [("audit", "denied")]


def _me(env, sub, **params):
    return env["client"].get("/v1/audit/events", params=params,
                              headers={"Authorization": "Bearer " + env["issuer"].token(sub)})


def test_self_query_only_returns_own_events(env):
    for i in range(3):
        _append(env, _rec(actor="usr_ALICE", details={"i": i}))
    _append(env, _rec(actor="usr_BOB"))
    resp = _me(env, "usr_ALICE")
    assert resp.status_code == 200, resp.text
    items = resp.json()["items"]
    assert [i["actor_id"] for i in items] == ["usr_ALICE"] * 3
    assert [i["details"]["i"] for i in items] == [2, 1, 0]  # newest first
    assert {"seq", "id", "action", "occurred_at", "recorded_at"} <= set(items[0])
    assert resp.json()["next_before"] is None
    assert [i["actor_id"] for i in _me(env, "usr_BOB").json()["items"]] == ["usr_BOB"]


def test_self_query_pages_with_before(env):
    for i in range(5):
        _append(env, _rec(details={"i": i}))
    page1 = _me(env, "usr_ALICE", limit=2).json()
    assert [i["details"]["i"] for i in page1["items"]] == [4, 3]
    page2 = _me(env, "usr_ALICE", limit=2, before=page1["next_before"]).json()
    assert [i["details"]["i"] for i in page2["items"]] == [2, 1]
    page3 = _me(env, "usr_ALICE", limit=2, before=page2["next_before"]).json()
    assert [i["details"]["i"] for i in page3["items"]] == [0]
    assert page3["next_before"] is None


@pytest.mark.parametrize("limit,status", [(1, 200), (200, 200), (201, 422), (0, 422), (-5, 422)])
def test_limit_bounds(env, limit, status):
    assert _me(env, "usr_ALICE", limit=limit).status_code == status


def test_internal_verify_endpoint(env):
    _append(env, _rec())
    token = ServiceSigner("probe", env["keys"]).token("audit")
    resp = env["client"].get("/internal/v1/audit/verify", headers={"Authorization": "Bearer " + token})
    assert resp.json() == {"ok": True, "checked": 1, "first_bad_seq": None}
    assert env["client"].get("/internal/v1/audit/verify").status_code == 401


def test_verify_script_exit_codes(env):
    script = str(REPO_ROOT / "scripts" / "verify_audit_chain.py")
    seq = _append(env, _rec())
    ok = subprocess.run([sys.executable, script, "--database-url", env["url"]], capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout) == {"ok": True, "checked": 1, "first_bad_seq": None}
    with env["db"].transaction() as c:
        c.execute(text("alter table audit_events disable trigger audit_events_append_only"))
        c.execute(text("update audit_events set action = 'x' where seq = :s"), {"s": seq})
        c.execute(text("alter table audit_events enable trigger audit_events_append_only"))
    bad = subprocess.run([sys.executable, script, "--database-url", env["url"]], capture_output=True, text=True)
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["first_bad_seq"] == seq


def test_all_routes_classified(env):
    assert unclassified_routes(env["app"]) == []
