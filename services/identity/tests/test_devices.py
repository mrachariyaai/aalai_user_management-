"""Devices a person signs in from, and the names other systems know them by."""
import base64
import hashlib
import json
import logging
import threading

from sqlalchemy import text

from aalai_common.ids import is_valid_id, new_id
from aalai_identity.repo import pseudonym

EXTERNAL_ID = "Zq9-personal-77"


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).all()


def _events(env, type: str) -> list[dict]:
    return [r.data for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _audits(env, prefix: str) -> list[dict]:
    return [a for a in _events(env, "audit.recorded") if a["action"].startswith(prefix)]


def _subject(env, identity_id: str) -> str:
    with env["db"].transaction() as c:
        return pseudonym(c, identity_id)


def _touch(env, identity_id: str, caller: str = "authentication", **body):
    return env["client"].post(f"/internal/v1/identities/{identity_id}/devices:touch", json=body,
                              headers=env["service_auth"](caller))


def _new_device(env, identity_id: str, **body) -> dict:
    resp = _touch(env, identity_id, **body)
    assert resp.status_code == 200, resp.text
    assert resp.json()["new"] is True
    return resp.json()


def _devices(env, identity_id: str) -> list[dict]:
    resp = env["client"].get("/v1/identity/me/devices", headers=env["user_auth"](identity_id))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _revoke(env, identity_id: str, device_id: str):
    return env["client"].delete(f"/v1/identity/me/devices/{device_id}", headers=env["user_auth"](identity_id))


def _links(env, method: str, body: dict, caller: str = "probe"):
    # json.dumps escapes a lone surrogate; the client's own encoder cannot send one.
    return env["client"].post(f"/internal/v1/external-links:{method}", content=json.dumps(body),
                              headers={**env["service_auth"](caller), "Content-Type": "application/json"})


def _link(env, identity_id: str, system: str = "odoo", external_id: str = EXTERNAL_ID, caller: str = "probe"):
    return _links(env, "link", {"system": system, "external_id": external_id, "identity_id": identity_id},
                  caller)


def _resolve(env, system: str = "odoo", external_id: str = EXTERNAL_ID, caller: str = "probe"):
    return _links(env, "resolve", {"system": system, "external_id": external_id}, caller)


def _together(calls) -> list:
    barrier, results = threading.Barrier(len(calls)), [None] * len(calls)

    def run(i, call):
        barrier.wait()
        results[i] = call()

    threads = [threading.Thread(target=run, args=(i, c)) for i, c in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_touch_new_device_returns_token_once_and_emits_device_registered(env, caplog):
    caplog.set_level(logging.DEBUG)
    identity_id = env["create"]()["id"]
    device = _new_device(env, identity_id, name="Ravi's phone", platform="android", user_agent="UA/1.0")
    assert set(device) == {"device_id", "new", "device_token"}
    assert is_valid_id(device["device_id"], "dev")
    token = device["device_token"]
    assert len(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))) == 32 and "=" not in token

    [row] = _rows(env, "select * from devices")
    assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()
    assert (row.name, row.platform, row.user_agent, row.revoked_at) == ("Ravi's phone", "android", "UA/1.0", None)
    assert _events(env, "device.registered") == [{"identity_id": identity_id, "device_id": device["device_id"]}]
    [audit] = _audits(env, "identity.device.")
    assert audit["action"] == "identity.device.registered" and audit["actor_id"] == "authentication"
    assert (audit["resource_type"], audit["resource_id"]) == ("device", device["device_id"])
    assert audit["subject_pseudonym"] == _subject(env, identity_id) and audit["details"] == {}
    everything = json.dumps([r.data for r in _rows(env, "select data from event_outbox")]) + caplog.text
    assert token not in everything and row.token_hash not in everything and "Ravi" not in everything


def test_touch_known_device_updates_last_seen_without_token(env):
    identity_id = env["create"]()["id"]
    device = _new_device(env, identity_id, name="laptop")
    [before] = _rows(env, "select last_seen_at from devices")
    events = _rows(env, "select count(*) as n from event_outbox")[0].n

    resp = _touch(env, identity_id, device_token=device["device_token"], name="renamed")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"device_id": device["device_id"], "new": False}
    [after] = _rows(env, "select last_seen_at, name from devices")
    assert after.last_seen_at > before.last_seen_at and after.name == "laptop"
    assert _rows(env, "select count(*) as n from event_outbox")[0].n == events


def test_foreign_or_revoked_device_token_becomes_new_device(env):
    mine, other = env["create"]()["id"], env["create"]()["id"]
    theirs = _new_device(env, other)
    [untouched] = _rows(env, "select * from devices")

    foreign = _new_device(env, mine, device_token=theirs["device_token"])
    assert foreign["device_id"] != theirs["device_id"] and foreign["device_token"] != theirs["device_token"]
    assert _rows(env, "select * from devices where id = :id", id=theirs["device_id"]) == [untouched]

    assert _revoke(env, mine, foreign["device_id"]).status_code == 204
    again = _new_device(env, mine, device_token=foreign["device_token"])
    assert again["device_id"] != foreign["device_id"]
    for unknown in ("nonsense", "", "\ud800"):
        resp = env["client"].post(f"/internal/v1/identities/{mine}/devices:touch",
                                  content=json.dumps({"device_token": unknown}),
                                  headers={**env["service_auth"]("authentication"),
                                           "Content-Type": "application/json"})
        assert resp.status_code == 200 and resp.json()["new"] is True, resp.text


def test_touch_rejects_unknown_identity_oversize_fields_and_other_callers(env):
    identity_id = env["create"]()["id"]
    assert _touch(env, new_id("usr")).status_code == 404
    for field, limit in [("name", 100), ("platform", 50), ("user_agent", 512)]:
        assert _touch(env, identity_id, **{field: "x" * (limit + 1)}).status_code == 422
        for bad in ("a\ud800", "a\x00"):
            resp = env["client"].post(f"/internal/v1/identities/{identity_id}/devices:touch",
                                      content=json.dumps({field: bad}),
                                      headers={**env["service_auth"]("authentication"),
                                               "Content-Type": "application/json"})
            assert resp.status_code == 422, resp.text
    assert _rows(env, "select 1 from devices") == []
    _new_device(env, identity_id, name="x" * 100, platform="x" * 50, user_agent="x" * 512)
    assert _touch(env, identity_id, caller="probe").status_code == 403
    path = f"/internal/v1/identities/{identity_id}/devices:touch"
    assert env["client"].post(path, json={}).status_code == 401
    assert env["client"].post(path, json={}, headers=env["user_auth"](identity_id)).status_code == 401


def test_list_and_revoke_own_device_emits_device_revoked(env):
    identity_id = env["create"]()["id"]
    assert _devices(env, identity_id) == []
    first = _new_device(env, identity_id, name="phone", platform="ios")["device_id"]
    second = _new_device(env, identity_id)["device_id"]
    listed = _devices(env, identity_id)
    assert all(set(d) == {"id", "name", "platform", "created_at", "last_seen_at"} for d in listed)
    assert [(d["id"], d["name"], d["platform"]) for d in listed] == [(first, "phone", "ios"), (second, None, None)]

    resp = _revoke(env, identity_id, first)
    assert resp.status_code == 204 and resp.content == b""
    assert [d["id"] for d in _devices(env, identity_id)] == [second]
    assert _revoke(env, identity_id, first).status_code == 404
    assert _events(env, "device.revoked") == [{"identity_id": identity_id, "device_id": first}]
    [audit] = _audits(env, "identity.device.revoked")
    assert (audit["actor_id"], audit["resource_type"], audit["resource_id"]) == (identity_id, "device", first)
    assert audit["subject_pseudonym"] == _subject(env, identity_id) and audit["details"] == {}
    assert env["client"].get("/v1/identity/me/devices").status_code == 401
    assert env["client"].delete(f"/v1/identity/me/devices/{second}").status_code == 401


def test_cannot_revoke_another_identitys_device(env):
    mine, other = env["create"]()["id"], env["create"]()["id"]
    theirs = _new_device(env, other)["device_id"]
    assert _devices(env, mine) == []
    assert _revoke(env, mine, theirs).status_code == 404
    assert _revoke(env, mine, new_id("dev")).status_code == 404
    assert [d["id"] for d in _devices(env, other)] == [theirs]
    assert _events(env, "device.revoked") == [] and _audits(env, "identity.device.revoked") == []


def test_external_link_idempotent_and_conflict(env, caplog):
    caplog.set_level(logging.DEBUG)
    mine, other = env["create"]()["id"], env["create"]()["id"]
    assert _resolve(env).status_code == 404
    created = _link(env, mine)
    assert created.status_code == 200 and created.json() == {"identity_id": mine}
    assert _resolve(env, caller="business-profile").json() == {"identity_id": mine}
    events = _rows(env, "select count(*) as n from event_outbox")[0].n
    again = _link(env, mine)
    assert again.status_code == 200 and again.json() == {"identity_id": mine}
    assert _rows(env, "select count(*) as n from event_outbox")[0].n == events
    conflict = _link(env, other)
    assert conflict.status_code == 409 and conflict.json()["error"]["code"] == "already_linked"
    assert EXTERNAL_ID not in conflict.text
    assert _resolve(env).json() == {"identity_id": mine}
    assert _link(env, other, system="crm").status_code == 200  # the same id in another system

    audits = _audits(env, "identity.external_link.")
    assert [(a["action"], a["details"]) for a in audits] == [
        ("identity.external_link.created", {"system": "odoo"}),
        ("identity.external_link.created", {"system": "crm"})]
    assert [a["subject_pseudonym"] for a in audits] == [_subject(env, mine), _subject(env, other)]
    assert all(a["resource_id"] is None and a["actor_id"] == "probe" for a in audits)
    everything = json.dumps([r.data for r in _rows(env, "select data from event_outbox")])
    everything += caplog.text
    assert EXTERNAL_ID not in everything


def test_external_link_validation_and_access(env):
    identity_id = env["create"]()["id"]
    for system, external_id in [("a", "x"), ("Odoo", "x"), ("1abc", "x"), ("a" * 33, "x"), ("odoo\n", "x"),
                                ("odoo", ""), ("odoo", "x" * 201), ("odoo", "x\x00"), ("odoo", "x\ud800")]:
        assert _link(env, identity_id, system, external_id).status_code == 422, (system, external_id)
        assert _resolve(env, system, external_id).status_code == 422, (system, external_id)
    assert _link(env, identity_id, "a" * 32, "x" * 200).status_code == 200
    assert _link(env, identity_id, "ab", "x").status_code == 200
    assert _link(env, new_id("usr")).status_code == 404
    assert len(_rows(env, "select 1 from external_identity_links")) == 2
    body = {"system": "odoo", "external_id": EXTERNAL_ID, "identity_id": identity_id}
    for path in ("/internal/v1/external-links:link", "/internal/v1/external-links:resolve"):
        assert env["client"].post(path, json=body).status_code == 401
        assert env["client"].post(path, json=body, headers=env["user_auth"](identity_id)).status_code == 401


def test_external_id_may_contain_a_slash(env):
    identity_id = env["create"]()["id"]
    linked = _link(env, identity_id, external_id="legacy/42")
    assert linked.status_code == 200, linked.text
    assert _resolve(env, external_id="legacy/42").json() == {"identity_id": identity_id}


def test_concurrent_links_of_one_external_id_never_500(env):
    ids = [env["create"]()["id"] for _ in range(6)]
    for n in range(3):
        responses = _together([lambda i=i: _link(env, i, external_id=f"e{n}") for i in ids])
        assert sorted(r.status_code for r in responses) == [200] + [409] * 5
    assert len(_audits(env, "identity.external_link.")) == 3
