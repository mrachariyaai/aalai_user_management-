"""Personal fields live in the erasable side table; the chain keeps only a salted digest of them."""
import json
import subprocess
import sys

from sqlalchemy import text

from aalai_common.audit import AuditRecord
from aalai_common.config import REPO_ROOT
from aalai_common.events import make_event
from aalai_common.outbox import OutboxRelay
from aalai_common.service_auth import ServiceSigner
from aalai_audit.chain import (FIELDS, GENESIS, PERSONAL_FIELDS, _canonical, append, canonical_hash,
                               personal_digest, verify_chain, verify_personal)

X, Y = "usr_XAVIER", "usr_YASMIN"


def _rec(actor=X, **kw) -> AuditRecord:
    kw.setdefault("ip", "203.0.113.7")
    kw.setdefault("user_agent", "AALAI-App/1.0")
    return AuditRecord(source_service="probe", actor_id=actor, actor_type="user",
                       action="probe.thing.created", resource_type="thing", resource_id="t1", **kw)


def _append(env, record):
    with env["db"].transaction() as c:
        return append(c, record)


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).mappings().all()


def _checks(env):
    with env["db"].transaction() as c:
        return verify_chain(c), verify_personal(c)


def _deliver_deleted(env, identity_id, source="identity"):
    event = make_event(source, "identity.deleted", {"identity_id": identity_id})
    token = ServiceSigner("events", env["keys"]).token("audit")
    return env["client"].post("/internal/v1/events", json={"event": event.model_dump(mode="json")},
                              headers={"Authorization": "Bearer " + token})


def _me(env, sub, **params):
    resp = env["client"].get("/v1/audit/events", params=params,
                             headers={"Authorization": "Bearer " + env["issuer"].token(sub)})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _append_legacy(env, record):
    """A row as written before the side table existed: raw fields in the chain, no digest."""
    values = {f: getattr(record, f) for f in FIELDS}
    values["details"] = json.dumps(record.details)
    params = ", ".join("cast(:details as jsonb)" if f == "details" else f":{f}" for f in FIELDS)
    with env["db"].transaction() as c:
        prev = c.execute(text("select hash from audit_events order by seq desc limit 1")).scalar() or GENESIS
        return c.execute(text(
            f"insert into audit_events ({', '.join(FIELDS)}, prev_hash, hash)"
            f" values ({params}, :prev_hash, :hash) returning seq"),
            {**values, "prev_hash": prev, "hash": canonical_hash(prev, _canonical(record))}).scalar()


def test_personal_digest_is_hmac_sha256_of_the_four_fields():
    import hashlib
    import hmac

    assert PERSONAL_FIELDS == ("actor_id", "on_behalf_of", "ip", "user_agent")
    body = '{"actor_id":"usr_A","ip":null,"on_behalf_of":null,"user_agent":null}'
    assert personal_digest(b"k" * 32, {"actor_id": "usr_A", "action": "ignored"}) == \
        hmac.new(b"k" * 32, body.encode(), hashlib.sha256).hexdigest()


def test_chain_rows_hold_no_personal_fields(env):
    seq = _append(env, _rec(on_behalf_of=Y))
    row = _rows(env, "select * from audit_events")[0]
    assert [row[f] for f in PERSONAL_FIELDS] == [None] * 4
    assert len(row["personal_digest"]) == 64
    side = _rows(env, "select * from audit_personal")[0]
    assert side["seq"] == seq and len(bytes(side["salt"])) == 32
    assert [side[f] for f in PERSONAL_FIELDS] == [X, Y, "203.0.113.7", "AALAI-App/1.0"]


def test_equal_personal_values_are_unlinkable_in_the_chain(env):
    _append(env, _rec())
    _append(env, _rec())
    assert len({r["personal_digest"] for r in _rows(env, "select personal_digest from audit_events")}) == 2


def test_duplicate_record_writes_one_side_row(env):
    record = _rec()
    assert _append(env, record) is not None
    assert _append(env, record) is None
    assert len(_rows(env, "select seq from audit_personal")) == 1


def test_chain_and_personal_digests_verify(env):
    for i in range(3):
        _append(env, _rec(details={"n": i}))
    _append(env, _rec(actor=None, ip=None, user_agent=None))
    assert _checks(env) == ((True, 4, None), (True, 4, None))


def test_tampered_personal_row_detected(env):
    _append(env, _rec())
    seq = _append(env, _rec())
    with env["db"].transaction() as c:
        c.execute(text("update audit_personal set ip = '6.6.6.6' where seq = :s"), {"s": seq})
    assert _checks(env) == ((True, 2, None), (False, 2, seq))


def test_identity_deleted_erases_side_rows_and_chain_still_verifies(env):
    _append(env, _rec(actor=X))
    _append(env, _rec(actor="agt_HELPER", on_behalf_of=X))
    kept = [_append(env, _rec(actor=Y)), _append(env, _rec(actor="agt_HELPER", on_behalf_of=Y))]

    resp = _deliver_deleted(env, X)
    assert resp.status_code == 200, resp.text
    assert [r["seq"] for r in _rows(env, "select seq from audit_personal order by seq")] == kept
    OutboxRelay(env["db"], env["app"].state.publisher).run_once()  # the erasure's own audit record

    erased = _rows(env, "select * from audit_events where action = 'audit.personal_fields.erased'")
    assert [(r["source_service"], r["details"], r["resource_id"]) for r in erased] == [("audit", {"rows": 2}, None)]
    (chain_ok, checked, _), (personal_ok, _, _) = _checks(env)
    assert (chain_ok, checked, personal_ok) == (True, 5, True)
    for table in ("audit_events", "audit_personal", "event_outbox"):
        dumped = [r["j"] for r in _rows(env, f"select row_to_json(t)::text as j from {table} t")]
        assert not any(X in j for j in dumped), table


def test_identity_deleted_from_another_service_rejected(env):
    _append(env, _rec())
    resp = _deliver_deleted(env, X, source="probe")
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "source_mismatch"
    assert len(_rows(env, "select seq from audit_personal")) == 1


def test_identity_deleted_without_identity_id_rejected(env):
    resp = _deliver_deleted(env, None)
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_identity_event"


def test_my_activity_reads_from_side_table_and_is_empty_after_erasure(env):
    _append(env, _rec(on_behalf_of=Y))
    _append(env, _rec(actor=Y))
    items = _me(env, X)["items"]
    assert [[i[f] for f in PERSONAL_FIELDS] for i in items] == [[X, Y, "203.0.113.7", "AALAI-App/1.0"]]
    assert set(items[0]) == {"seq", "recorded_at", *FIELDS}
    assert _deliver_deleted(env, X).status_code == 200
    assert _me(env, X) == {"items": [], "next_before": None}
    assert len(_me(env, Y)["items"]) == 1


def test_legacy_rows_without_digest_still_verify_and_list(env):
    old = _append_legacy(env, _rec(details={"n": "old"}))
    new = _append(env, _rec(details={"n": "new"}))
    newer = _append(env, _rec(details={"n": "newer"}))
    assert _checks(env) == ((True, 3, None), (True, 2, None))
    page = _me(env, X, limit=2)
    assert [i["seq"] for i in page["items"]] == [newer, new]
    last = _me(env, X, limit=2, before=page["next_before"])
    assert [(i["seq"], i["actor_id"], i["ip"]) for i in last["items"]] == [(old, X, "203.0.113.7")]
    assert last["next_before"] is None


def test_verify_endpoint_and_script_report_personal_check(env):
    seq = _append(env, _rec())
    with env["db"].transaction() as c:
        c.execute(text("update audit_personal set user_agent = 'x'"))
    expected = {"ok": True, "checked": 1, "first_bad_seq": None,
                "personal_ok": False, "personal_checked": 1, "personal_first_bad_seq": seq}
    token = ServiceSigner("probe", env["keys"]).token("audit")
    resp = env["client"].get("/internal/v1/audit/verify", headers={"Authorization": "Bearer " + token})
    assert resp.json() == expected
    run = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "verify_audit_chain.py"),
                          "--database-url", env["url"]], capture_output=True, text=True)
    assert run.returncode == 1, run.stderr
    assert json.loads(run.stdout) == expected


def test_subscribes_to_identity_deleted(env):
    assert "identity.deleted" in env["app"].state.subscriptions
