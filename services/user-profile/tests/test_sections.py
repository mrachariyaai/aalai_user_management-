"""data-vault records which vault sections a person has filled: a name and a version, never their content."""
import json
import random
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import text

from aalai_common.ids import new_id

URL = "/internal/v1/vault-sections"


def _rows(env, sql, **params):
    with env["db"].transaction() as conn:
        return conn.execute(text(sql), params).all()


def _outbox(env, type):
    return [r.data for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _events(env):
    return _outbox(env, "vault.section_updated")


def _audits(env, action=None):
    return [r for r in _outbox(env, "audit.recorded") if action is None or r["action"] == action]


def _put(env, body, headers=None):
    return env["client"].put(URL, json=body,
                             headers=env["service_auth"]("data-vault") if headers is None else headers)


def _body(identity_id, section="lifestyle", version=1):
    return {"identity_id": identity_id, "section": section, "version": version}


def _record(env, identity_id, section="lifestyle", version=1):
    resp = _put(env, _body(identity_id, section, version))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _refused(resp, status, code):
    assert resp.status_code == status and resp.json()["error"]["code"] == code, resp.text


def _me(env, identity_id):
    resp = env["client"].get("/v1/users/me", headers=env["user_auth"](identity_id))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _nothing_written(env):
    assert _rows(env, "select 1 from users") == [] and _rows(env, "select 1 from user_profiles") == []
    assert _events(env) == []


def test_record_section_then_me_lists_it(env):
    x = new_id("usr")
    assert _me(env, x)["sections"] == []
    reply = _record(env, x, "family", 2)
    assert set(reply) == {"section", "version", "updated_at", "changed"}
    assert (reply["section"], reply["version"], reply["changed"]) == ("family", 2, True)
    _record(env, x, "basic", 2**53)
    later = _record(env, x, "family", 5)
    sections = _me(env, x)["sections"]
    assert [(s["section"], s["version"]) for s in sections] == [("basic", 2**53), ("family", 5)]
    assert set(sections[1]) == {"section", "version", "updated_at"}
    assert sections[1]["updated_at"] == later["updated_at"] > reply["updated_at"]
    for path, body in (("/v1/users/me", {"preferred_language": "hi"}),
                       ("/v1/users/me/preferences", {"channels": ["sms"]})):
        resp = env["client"].patch(path, json=body, headers=env["user_auth"](x))
        assert resp.json()["sections"] == sections, resp.text


def test_same_version_again_is_idempotent_and_silent(env):
    x = new_id("usr")
    first = _record(env, x, version=4)
    assert _record(env, x, version=4) == {**first, "changed": False}
    assert len(_events(env)) == 1
    [record] = _audits(env, "user_profile.vault_section.recorded")
    assert record["details"] == {"section": "lifestyle", "version": 4}
    assert record["actor_id"] == "data-vault" and record["actor_type"] == "service"
    assert record["resource_id"] is None and record["subject_pseudonym"] is None
    assert x not in json.dumps(_audits(env))


def test_older_version_is_409_stale_version(env):
    x = new_id("usr")
    _record(env, x, version=3)
    resp = _put(env, _body(x, version=2))
    _refused(resp, 409, "stale_version")
    assert resp.json()["error"]["details"] == {"current": 3}
    assert [s["version"] for s in _me(env, x)["sections"]] == [3]
    assert len(_events(env)) == 1


@pytest.mark.parametrize("section", ["service", "Lifestyle", "documents", "", "basic "])
def test_section_names_are_a_closed_list(env, section):
    _refused(_put(env, _body(new_id("usr"), section)), 422, "invalid_section")
    _nothing_written(env)


@pytest.mark.parametrize("who, status, code", [
    ("probe", 403, "service_not_allowed"), ("identity", 403, "service_not_allowed"),
    ("no_token", 401, "unauthenticated"), ("person", 401, None),
])
def test_only_data_vault_may_record(env, who, status, code):
    x = new_id("usr")
    headers = ({} if who == "no_token" else env["user_auth"](x) if who == "person"
               else env["service_auth"](who))
    resp = _put(env, _body(x), headers)
    assert resp.status_code == status, resp.text
    if code:
        assert resp.json()["error"]["code"] == code
    _nothing_written(env)


def test_section_event_carries_metadata_only(env):
    x = new_id("usr")
    _record(env, x, "location", 7)
    [data] = _events(env)
    assert set(data) == {"identity_id", "section", "version"}
    assert data == {"identity_id": x, "section": "location", "version": 7}


def test_concurrent_records_keep_the_highest_version(env):
    x = new_id("usr")
    versions = random.sample(range(1, 21), 20)
    start = Barrier(8)

    def send(indexed):
        index, version = indexed
        if index < 8:
            start.wait()
        return version, _put(env, _body(x, version=version))

    with ThreadPoolExecutor(max_workers=8) as pool:
        replies = list(pool.map(send, enumerate(versions)))
    advanced = []
    for version, resp in replies:
        assert resp.status_code in (200, 409), resp.text
        if resp.status_code == 200 and resp.json()["changed"]:
            advanced.append(version)
    assert [s["version"] for s in _me(env, x)["sections"]] == [20]
    assert [e["version"] for e in _events(env)] == sorted(advanced)
    assert len(_audits(env, "user_profile.account.created")) == 1


def test_record_for_an_account_not_yet_created_creates_it(env):
    x = new_id("usr")
    _record(env, x)
    assert len(_rows(env, "select 1 from users")) == 1
    assert len(_rows(env, "select 1 from user_preferences")) == 1
    _record(env, x, version=2)
    [record] = _audits(env, "user_profile.account.created")
    assert record["details"] == {"trigger": "vault_section"}
    assert record["actor_id"] == "data-vault" and record["resource_id"] is None
    assert x not in str(record)


@pytest.mark.parametrize("identity_id", [new_id("biz"), "x"])
def test_identity_id_must_be_a_user_id(env, identity_id):
    resp = _put(env, _body(identity_id))
    _refused(resp, 422, "invalid_identity_id")
    assert identity_id not in resp.json()["error"]["message"]
    _nothing_written(env)


@pytest.mark.parametrize("version", [0, -1, "3", 1.5, True, 2**53 + 1, None])
def test_version_must_be_a_positive_integer(env, version):
    assert _put(env, _body(new_id("usr"), version=version)).status_code == 422
    _nothing_written(env)


def test_record_refuses_unknown_fields(env):
    assert _put(env, {**_body(new_id("usr")), "value": "vegetarian"}).status_code == 422
    _nothing_written(env)
