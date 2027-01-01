"""A guardian adds a minor: a real AALAI identity with no way to sign in, linked to them once however often they
tap, and the minor's account data, like the guardian's evidence and keys, never in clear."""
import hashlib
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_common.config import ServiceDirectory
from aalai_common.errors import ServiceUnavailable
from aalai_common.events import make_event
from aalai_common.ids import is_valid_id, new_id
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner
from aalai_common.testing import TestIssuer
from aalai_user_profile import api_dependents
from aalai_user_profile.guardians import SelfDeclarationVerifier
from aalai_user_profile.identity_client import HttpIdentityClient, identity_unavailable

URL = "/v1/users/me/dependents"
EVIDENCE = {"method": "self_declaration", "adult": True, "guardian": True}
METHOD = "self_declaration+verified_mobile"


def _rows(env, sql, **params):
    with env["db"].transaction() as conn:
        return conn.execute(text(sql), params).all()


def _outbox(env, type):
    return [r.data for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _audits(env, action=None):
    return [r for r in _outbox(env, "audit.recorded") if action is None or r["action"] == action]


def _triggers(env):
    return [r["details"]["trigger"] for r in _audits(env, "user_profile.account.created")]


def _guardian(env, **person):
    holder = env["identity"].add_person(**person)
    return holder, env["user_auth"](holder)


def _add(env, auth, name="Anu Raman", key=None, **body):
    headers = {**auth, **({"Idempotency-Key": key} if key is not None else {})}
    return env["client"].post(URL, json={"display_name": name, "guardian_evidence": EVIDENCE, **body},
                              headers=headers)


def _added(env, auth, name="Anu Raman", **kw):
    resp = _add(env, auth, name, **kw)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _list(env, auth):
    resp = env["client"].get(URL, headers=auth)
    assert resp.status_code == 200, resp.text
    return resp.json()["dependents"]


def _edit(env, auth, link_id, body):
    return env["client"].patch(f"{URL}/{link_id}", json=body, headers=auth)


def _refused(resp, status, code):
    assert resp.status_code == status and resp.json()["error"]["code"] == code, resp.text


def _account(env, identity_id):
    return _rows(env, "select 1 from users where id = :id", id=identity_id)


def _assert_nowhere(env, *values):
    """No text or JSON column of the database holds any of ``values``."""
    columns = _rows(env, "select table_schema, table_name, column_name from information_schema.columns"
                         " where data_type in ('text', 'jsonb', 'character varying')"
                         " and table_schema not in ('pg_catalog', 'information_schema')")
    assert {"users", "dependents", "event_outbox"} <= {c.table_name for c in columns}
    for schema, table, column in columns:
        for (stored,) in _rows(env, f'select "{column}"::text from "{schema}"."{table}"'):
            for value in values:
                assert value not in (stored or ""), (table, column)


def _nothing_written(env):
    assert _rows(env, "select 1 from users") == [] and _rows(env, "select 1 from dependents") == []
    assert {r.type for r in _rows(env, "select type from event_outbox")} <= {"audit.recorded"}
    assert all(r["action"] == f"http.POST {URL}" for r in _audits(env))  # the request's own record only


def test_add_a_minor_creates_an_identity_and_a_guardian_link(env):
    holder, auth = _guardian(env)
    env["clock"].now = 1_800_000_000.0
    item = _added(env, auth, preferred_language="ta-in")
    [minor] = env["identity"].created
    assert env["identity"].get_identity(minor)["verified"] == []  # no identifier: no way to sign in
    assert is_valid_id(item["link_id"], "dep")
    assert item == {"link_id": item["link_id"], "type": "guardian",
                    "dependent": {"aalai_id": minor, "display_name": "Anu Raman", "preferred_language": "ta-IN"},
                    "verification": {"method": METHOD, "verified_at": item["verification"]["verified_at"]},
                    "created_at": item["created_at"]}
    verified_at = datetime.fromisoformat(item["verification"]["verified_at"])
    assert verified_at == datetime.fromtimestamp(1_800_000_000, timezone.utc)  # the app's clock
    assert _list(env, auth) == [item]
    assert _outbox(env, "dependent.linked") == [
        {"link_id": item["link_id"], "type": "guardian", "holder_id": holder, "dependent_id": minor}]
    [record] = _audits(env, "user_profile.dependent.added")
    assert (record["actor_id"], record["actor_type"]) == (holder, "user")
    assert (record["resource_type"], record["resource_id"]) == ("dependent_link", item["link_id"])
    assert record["details"] == {"type": "guardian", "verification_method": METHOD}
    assert record["subject_pseudonym"] is None
    assert _triggers(env) == ["request", "dependent"]  # the guardian's account, then the minor's
    for record in _audits(env):  # the minor's AALAI ID is in no audit record
        assert minor not in json.dumps(record)
    me = env["client"].get("/v1/users/me", headers=auth).json()
    assert (me["aalai_id"], me["display_name"]) == (holder, None)  # the guardian's own account is untouched


def test_list_shows_the_callers_own_dependents_in_the_order_added(env):
    _, auth = _guardian(env)
    _, other = _guardian(env)
    first = _added(env, auth, "Anu Raman")
    _added(env, other, "Kavin Das")
    second = _added(env, auth, "Meera Raman", preferred_language="ml")
    assert _list(env, auth) == [first, second]
    assert [d["dependent"]["display_name"] for d in _list(env, other)] == ["Kavin Das"]
    stranger = new_id("usr")
    assert _list(env, env["user_auth"](stranger)) == []
    assert _account(env, stranger) == []  # listing creates no account


def test_same_idempotency_key_makes_one_dependent(env):
    _, auth = _guardian(env)
    key = "tap-3f9c2e7a-first"
    first = _add(env, auth, key=key)
    assert first.status_code == 201, first.text
    again = _add(env, auth, key=key)
    assert again.status_code == 200, again.text
    assert again.json() == first.json()
    assert len(env["identity"].created) == 1
    assert _rows(env, "select idempotency_key_hash from dependents") == [(hashlib.sha256(key.encode()).hexdigest(),)]
    _assert_nowhere(env, key)
    for bad in ("a b", "k" * 201, "", "tap\ttab"):
        resp = _add(env, auth, key=bad)
        _refused(resp, 422, "invalid_idempotency_key")
        assert "kkkk" not in resp.text and "tab" not in resp.text
    assert len(env["identity"].created) == 1  # nothing minted for them
    assert _add(env, auth, key="k" * 200).status_code == 201
    assert _add(env, auth, key="tap-3f9c2e7a-second").status_code == 201
    assert _add(env, auth).status_code == 201 and _add(env, auth).status_code == 201  # no key: no replay
    assert len(_list(env, auth)) == 5


def test_same_idempotency_key_with_another_body_answers_the_first_link(env):
    """A key names one add: a request that repeats it answers what the first made, whatever its body, and adds and
    changes nothing. The bodies are not compared (resolution 7)."""
    _, auth = _guardian(env)
    first = _added(env, auth, "Anu Raman", key="tap-1")
    again = _add(env, auth, "Meera Raman", key="tap-1", preferred_language="ml")
    assert again.status_code == 200, again.text
    assert again.json() == first
    assert len(env["identity"].created) == 1 and _list(env, auth) == [first]  # still Anu Raman, in en
    assert len(_outbox(env, "dependent.linked")) == 1 and _outbox(env, "profile.updated") == []
    assert len(_audits(env, "user_profile.dependent.added")) == 1


def test_a_key_is_the_guardians_own(env):
    _, auth = _guardian(env)
    _, other = _guardian(env)
    mine = _added(env, auth, key="shared-key")
    theirs = _added(env, other, "Kavin Das", key="shared-key")
    assert theirs["link_id"] != mine["link_id"]
    assert [d["link_id"] for d in _list(env, other)] == [theirs["link_id"]]


def test_concurrent_adds_with_one_key_make_one_link(env):
    holder, auth = _guardian(env)
    start = Barrier(5)

    def add(_):
        start.wait()
        return _add(env, auth, key="double-tap")

    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(add, range(5)))
    assert sorted(r.status_code for r in replies) == [200, 200, 200, 200, 201], [r.text for r in replies]
    [link_id] = {r.json()["link_id"] for r in replies}
    [(stored, minor)] = _rows(env, "select id, dependent_id from dependents")
    assert stored == link_id
    assert len(_outbox(env, "dependent.linked")) == 1
    assert len(_audits(env, "user_profile.dependent.added")) == 1
    # The identities minted for the requests that lost are linked to no one. Nothing delivers their user.registered
    # here; on the real stack it arrives, and each gets an account (users and user_preferences rows) like anyone's:
    # Plan 6's orphan sweep deletes both with the identity.
    assert {r.id for r in _rows(env, "select id from users")} == {holder, minor}


def test_a_key_used_while_the_identity_was_minted_answers_with_that_link(env, monkeypatch):
    """The second tap lands while the first is minting: under the guardian's lock, the key is checked again, and
    the first request answers with that link without trying to add its own."""
    _, auth = _guardian(env)
    inner, inserts = {}, []
    real = api_dependents.add_guardian_link

    def counted(conn, **link):
        inserts.append(link["dependent_id"])
        return real(conn, **link)

    monkeypatch.setattr(api_dependents, "add_guardian_link", counted)

    def tap_again(_minor):
        env["identity"].on_create = None
        inner["resp"] = _add(env, auth, key="tap")

    env["identity"].on_create = tap_again
    outer = _add(env, auth, key="tap")
    assert inner["resp"].status_code == 201, inner["resp"].text
    assert outer.status_code == 200 and outer.json() == inner["resp"].json(), outer.text
    assert inserts == [env["identity"].created[1]]  # the inner request's alone
    unlinked, linked = env["identity"].created
    assert _rows(env, "select dependent_id from dependents") == [(linked,)]
    assert _account(env, unlinked) == []  # the outer request wrote nothing
    assert len(_outbox(env, "dependent.linked")) == 1


def test_a_lost_key_race_answers_with_the_winners_link(env, monkeypatch):
    """Should the key's unique index still refuse the insert, the request answers with the link that won."""
    _, auth = _guardian(env)
    winner = _added(env, auth, key="tap")
    real, looked_up = api_dependents.link_for_key, []

    def blind_twice(conn, holder_id, key_hash):  # misses the winner before minting and under the lock
        looked_up.append(key_hash)
        return None if len(looked_up) <= 2 else real(conn, holder_id, key_hash)

    monkeypatch.setattr(api_dependents, "link_for_key", blind_twice)
    resp = _add(env, auth, key="tap")
    assert resp.status_code == 200 and resp.json() == winner, resp.text
    assert len(looked_up) == 3
    loser = env["identity"].created[-1]
    assert _rows(env, "select dependent_id from dependents") == [(winner["dependent"]["aalai_id"],)]
    assert _account(env, loser) == []  # its unit of work rolled back
    assert len(_outbox(env, "dependent.linked")) == 1 and len(_audits(env, "user_profile.dependent.added")) == 1


def test_identity_down_is_503_and_nothing_written(env, monkeypatch):
    _, auth = _guardian(env)
    env["identity"].down = True  # the guardian cannot be checked
    _refused(_add(env, auth, key="k1"), 503, "identity_unavailable")
    _nothing_written(env)
    env["identity"].down = False

    def unreachable():  # the guardian is checked, then no identity can be minted
        raise identity_unavailable()

    monkeypatch.setattr(env["identity"], "create_user_identity", unreachable)
    _refused(_add(env, auth, key="k1"), 503, "identity_unavailable")
    _nothing_written(env)
    assert [r["reason"] for r in _audits(env)] == ["identity_unavailable"] * 2
    monkeypatch.undo()
    assert _add(env, auth, key="k1").status_code == 201  # the key was not used up


def test_dependent_limit(env):
    _, auth = _guardian(env)
    for i in range(10):
        _added(env, auth, f"Child {i}")
    _refused(_add(env, auth, "Child 10"), 409, "dependent_limit")
    assert len(env["identity"].created) == 10  # no identity minted for the eleventh
    assert len(_list(env, auth)) == 10
    _, other = _guardian(env)
    assert _add(env, other, "Kavin Das").status_code == 201  # each guardian has their own limit


def test_dependent_limit_is_checked_again_under_the_guardians_lock(env):
    _, auth = _guardian(env)
    for i in range(9):
        _added(env, auth, f"Child {i}")
    inner = {}

    def add_the_tenth(_minor):
        env["identity"].on_create = None
        inner["resp"] = _add(env, auth, "Child 9")

    env["identity"].on_create = add_the_tenth
    _refused(_add(env, auth, "Child 10"), 409, "dependent_limit")
    assert inner["resp"].status_code == 201, inner["resp"].text
    assert len(_list(env, auth)) == 10
    refused_minor = env["identity"].created[9]  # minted before the check under the lock refused it
    assert _account(env, refused_minor) == []


def test_concurrent_adds_stop_at_the_limit(env):
    """Adds racing for the last place: the guardian's lock lets one in."""
    _, auth = _guardian(env)
    for i in range(9):
        _added(env, auth, f"Child {i}")
    start = Barrier(5)

    def add(i):
        start.wait()
        return _add(env, auth, f"Racer {i}")

    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(add, range(5)))
    assert sorted(r.status_code for r in replies) == [201, 409, 409, 409, 409], [r.text for r in replies]
    assert {r.json()["error"]["code"] for r in replies if r.status_code == 409} == {"dependent_limit"}
    assert len(_list(env, auth)) == 10
    assert len(_rows(env, "select 1 from dependents")) == 10


def test_a_replayed_key_at_the_limit_answers_with_its_link(env):
    """The tenth child is added with a key and the answer is lost, so the client sends it again. The key is looked up
    before the limit is checked, the guardian is verified or anything is minted: the retry gets the tenth link."""
    _, auth = _guardian(env)
    for i in range(9):
        _added(env, auth, f"Child {i}")
    tenth = _add(env, auth, "Child 9", key="tap-tenth")
    assert tenth.status_code == 201, tenth.text
    minted, calls = list(env["identity"].created), list(env["identity"].calls)
    again = _add(env, auth, "Child 9", key="tap-tenth")
    assert again.status_code == 200 and again.json() == tenth.json(), again.text
    assert env["identity"].created == minted and env["identity"].calls == calls  # identity was not asked
    env["identity"].down = True
    during_an_outage = _add(env, auth, "Child 9", key="tap-tenth")
    assert during_an_outage.status_code == 200 and during_an_outage.json() == tenth.json(), during_an_outage.text
    assert len(_list(env, auth)) == 10 and len(_outbox(env, "dependent.linked")) == 10


def test_a_same_key_tap_for_the_last_place_answers_with_the_winners_link(env):
    """A double tap on the tenth child: the second tap lands while the first is minting, and takes the last place.
    Under the guardian's lock the key is checked again before the limit, so the first answers with that link."""
    _, auth = _guardian(env)
    for i in range(9):
        _added(env, auth, f"Child {i}")
    inner = {}

    def tap_again(_minor):
        env["identity"].on_create = None
        inner["resp"] = _add(env, auth, "Child 9", key="tap-last")

    env["identity"].on_create = tap_again
    outer = _add(env, auth, "Child 9", key="tap-last")
    assert inner["resp"].status_code == 201, inner["resp"].text
    assert outer.status_code == 200 and outer.json() == inner["resp"].json(), outer.text
    assert len(_list(env, auth)) == 10 and len(_outbox(env, "dependent.linked")) == 10
    unlinked, linked = env["identity"].created[9:]
    assert outer.json()["dependent"]["aalai_id"] == linked
    assert _account(env, unlinked) == []  # the first tap wrote nothing


@pytest.mark.parametrize("read", ["link_for_key", "count_guardian_links"])
def test_a_same_key_tap_for_the_last_place_during_the_advance_check_answers_with_its_link(env, monkeypatch, read):
    """The second tap commits the tenth link while the first is checked before minting: just before the first looks
    its key up, or just before it counts the links. Whichever it reads first, it answers with that link, never 409."""
    _, auth = _guardian(env)
    for i in range(9):
        _added(env, auth, f"Child {i}")
    real, inner, asked = getattr(api_dependents, read), {}, len(env["identity"].calls)

    def tap_again(*args):
        if len(env["identity"].calls) == asked:  # identity not asked yet: the check before minting, with no lock held
            monkeypatch.setattr(api_dependents, read, real)  # once: the second tap reads as usual
            inner["resp"] = _add(env, auth, "Child 9", key="tap-last")
        return real(*args)

    monkeypatch.setattr(api_dependents, read, tap_again)
    outer = _add(env, auth, "Child 9", key="tap-last")
    assert inner, "the first tap made no such read before identity was asked"
    assert inner["resp"].status_code == 201, inner["resp"].text
    assert outer.status_code == 200 and outer.json() == inner["resp"].json(), outer.text
    assert len(_list(env, auth)) == 10 and len(_outbox(env, "dependent.linked")) == 10


def test_concurrent_adds_with_one_key_for_the_last_place_make_one_link(env):
    """Five taps with one key racing for the last place: one link, and every answer carries it."""
    _, auth = _guardian(env)
    for i in range(9):
        _added(env, auth, f"Child {i}")
    start = Barrier(5)

    def add(_):
        start.wait()
        return _add(env, auth, "Child 9", key="tap-last")

    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(add, range(5)))
    assert sorted(r.status_code for r in replies) == [200, 200, 200, 200, 201], [r.text for r in replies]
    [link_id] = {r.json()["link_id"] for r in replies}
    assert _rows(env, "select id from dependents where idempotency_key_hash is not null") == [(link_id,)]
    assert len(_list(env, auth)) == 10 and len(_outbox(env, "dependent.linked")) == 10


def test_edit_a_dependents_account(env):
    holder, auth = _guardian(env)
    item = _added(env, auth)
    minor, link_id = item["dependent"]["aalai_id"], item["link_id"]
    resp = _edit(env, auth, link_id, {"display_name": " Anu  Priya ", "preferred_language": "hi"})
    assert resp.status_code == 200, resp.text
    edited = resp.json()
    assert edited == {**item, "dependent": {"aalai_id": minor, "display_name": "Anu  Priya",
                                            "preferred_language": "hi"}}
    assert _list(env, auth) == [edited]
    assert _outbox(env, "profile.updated") == [{"identity_id": minor, "fields": ["display_name",
                                                                                 "preferred_language"]}]
    [record] = _audits(env, "user_profile.dependent.updated")
    assert record["actor_id"] == holder and record["details"] == {"fields": ["display_name", "preferred_language"]}
    assert (record["resource_type"], record["resource_id"]) == ("dependent_link", link_id)
    assert minor not in json.dumps(record)
    for body, code in (({"display_name": None}, "invalid_display_name"),
                       ({"display_name": "Anu\u202ePriya"}, "invalid_display_name"),
                       ({"display_name": None, "preferred_language": "english"}, "invalid_display_name"),
                       ({"preferred_language": "english"}, "invalid_language"),
                       ({"preferred_language": None}, "invalid_language"),
                       ({"display_name": "Anu", "role": "admin"}, "validation_failed")):
        _refused(_edit(env, auth, link_id, body), 422, code)
    assert _list(env, auth) == [edited]
    _, other = _guardian(env)
    for who, link in ((other, link_id), (auth, new_id("dep")), (auth, "x"), (auth, minor), (auth, "dep_%00")):
        _refused(_edit(env, who, link, {"display_name": "Mallory"}), 404, "not_found")
    assert _list(env, auth) == [edited] and len(_outbox(env, "profile.updated")) == 1
    me = env["client"].get("/v1/users/me", headers=auth).json()
    assert me["display_name"] is None and me["preferred_language"] == "en"  # the guardian's own, untouched


def test_dependent_edit_with_same_values_emits_nothing(env):
    _, auth = _guardian(env)
    item = _added(env, auth, preferred_language="ta")
    written = len(_audits(env))
    sealed = "select id, account_enc from users order by id"
    stored = _rows(env, sealed)
    resp = _edit(env, auth, item["link_id"], {"display_name": "Anu Raman", "preferred_language": "ta"})
    assert resp.status_code == 200 and resp.json() == item, resp.text
    assert _rows(env, sealed) == stored
    assert _outbox(env, "profile.updated") == []
    assert [r["action"] for r in _audits(env)[written:]] == [f"http.PATCH {URL}/{{link_id}}"]


def test_only_active_guardian_links_can_be_edited(env):
    holder, auth = _guardian(env)
    item = _added(env, auth)
    adult = new_id("usr")
    assert env["client"].get("/v1/users/me", headers=env["user_auth"](adult)).status_code == 200
    delegate_link = new_id("dep")
    with env["db"].transaction() as conn:  # a family delegate's link, as Task 5 makes them
        conn.execute(text("insert into dependents (id, type, holder_id, dependent_id)"
                          " values (:id, 'family_delegate', :holder, :adult)"),
                     {"id": delegate_link, "holder": holder, "adult": adult})
    _refused(_edit(env, auth, delegate_link, {"display_name": "Mallory"}), 404, "not_found")
    assert _list(env, auth) == [item]  # only guardian links are dependents
    with env["db"].transaction() as conn:
        conn.execute(text("update dependents set status = 'ended', ended_at = now(), end_reason = 'claimed'"
                          " where id = :id"), {"id": item["link_id"]})
    _refused(_edit(env, auth, item["link_id"], {"display_name": "Mallory"}), 404, "not_found")
    assert _list(env, auth) == []
    assert _outbox(env, "profile.updated") == []


def test_name_survives_user_registered_arriving_first(env):
    _, auth = _guardian(env)
    delivered = []

    def deliver_registration(minor):
        delivered.append(env["deliver"](make_event("identity", "user.registered", {"identity_id": minor})))

    env["identity"].on_create = deliver_registration
    item = _added(env, auth, preferred_language="ta")
    [resp] = delivered
    assert resp.status_code == 200 and len(resp.json()["handled"]) == 1, resp.text
    assert (item["dependent"]["display_name"], item["dependent"]["preferred_language"]) == ("Anu Raman", "ta")
    assert _list(env, auth) == [item]
    assert _triggers(env) == ["user.registered", "request"]  # the minor's account was created once, by the event


def test_name_survives_user_registered_arriving_late(env):
    _, auth = _guardian(env)
    item = _added(env, auth, preferred_language="ta")
    resp = env["deliver"](make_event("identity", "user.registered", {"identity_id": item["dependent"]["aalai_id"]}))
    assert resp.status_code == 200 and len(resp.json()["handled"]) == 1, resp.text
    assert _list(env, auth) == [item]
    assert _triggers(env) == ["request", "dependent"]
    assert len(_rows(env, "select 1 from users")) == 2


@pytest.mark.parametrize("method", ["POST", "GET", "PATCH"])
@pytest.mark.parametrize("who", ["agent", "application", "delegated"])
def test_dependent_routes_need_a_direct_user(env, who, method):
    holder = env["identity"].add_person()
    claims = {"agent": {"kind": "agent"}, "application": {"client_id": new_id("app")},
              "delegated": {"act": {"sub": new_id("agt")}}}[who]
    path, body = {"POST": (URL, {"display_name": "Anu Raman", "guardian_evidence": EVIDENCE}), "GET": (URL, None),
                  "PATCH": (f"{URL}/{new_id('dep')}", {"display_name": "Anu Raman"})}[method]
    resp = env["client"].request(method, path, json=body, headers=env["user_auth"](holder, **claims))
    _refused(resp, 403, "user_required")
    [record] = _audits(env)
    assert record["result"] == "denied" and record["reason"] == "user_required"
    assert env["identity"].calls == []
    assert _rows(env, "select 1 from users") == [] and _rows(env, "select 1 from dependents") == []


@pytest.mark.parametrize("body, code", [
    ({"display_name": "Anu\u202eRaman"}, "invalid_display_name"),
    ({"display_name": "   "}, "invalid_display_name"),
    ({"display_name": "Anu\x00Raman"}, "invalid_display_name"),
    ({"display_name": "Anu Raman", "preferred_language": "english"}, "invalid_language"),
    ({"display_name": "Anu Raman", "preferred_language": None}, "invalid_language"),
    ({}, "validation_failed"),  # a dependent's name is required
    ({"display_name": None}, "validation_failed"),
    ({"display_name": "Anu Raman", "date_of_birth": "2015-04-01"}, "validation_failed"),
])
def test_an_invalid_body_reaches_no_one(env, body, code):
    """The body is checked first: a bad one never asks identity, mints nothing, and beats a bad key."""
    _, auth = _guardian(env)
    resp = env["client"].post(URL, json={"guardian_evidence": EVIDENCE, **body},
                              headers={**auth, "Idempotency-Key": "not a key"})
    _refused(resp, 422, code)
    assert "Raman" not in resp.text and "2015" not in resp.text
    assert env["identity"].calls == []
    _nothing_written(env)


def test_dependent_values_appear_nowhere_in_plaintext(env, caplog):
    # Values of five or more characters: a shorter one could turn up by chance inside base64 ciphertext.
    caplog.set_level(logging.DEBUG)
    _, auth = _guardian(env)
    item = _added(env, auth, "Anuradha Raman", key="tap-secret-81f3", preferred_language="ta-IN")
    assert _edit(env, auth, item["link_id"], {"display_name": "Anuradha Priya"}).status_code == 200
    _refused(_add(env, auth, "Anuradha\x07Raman"), 422, "invalid_display_name")
    _refused(_add(env, auth, guardian_evidence={**EVIDENCE, "dob": "2015-04-01"}), 422, "invalid_guardian_evidence")
    stored = _rows(env, "select account_enc from users where id = :id", id=item["dependent"]["aalai_id"])
    assert stored[0].account_enc.startswith("v1.")
    values = ("Anuradha", "Priya", "Raman", "ta-IN", "tap-secret-81f3", "2015-04-01")
    _assert_nowhere(env, *values)
    for value in values:
        assert value not in caplog.text


# identity, as user-profile reaches it


def _shape(value):
    """Keys and value types, so two answers compare without their ids."""
    if isinstance(value, dict):
        return {k: _shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(v) for v in value]
    return type(value).__name__


def _identity_script(identity, both: str, email_only: str) -> list:
    """The same calls against identity or its fake: a minor minted, then three people and two non-people read."""
    minor = identity.create_user_identity()
    ulid = minor["id"].split("_", 1)[1]
    return [
        _shape(minor), minor["kind"], is_valid_id(minor["id"], "usr"), minor["did"] == f"did:web:id.aalai.test:id:{ulid}",
        identity.get_identity(minor["id"]) == {**minor, "status": "active", "verified": []},
        _shape(identity.get_identity(both)), identity.get_identity(both)["verified"],
        identity.get_identity(email_only)["verified"],
        identity.get_identity(new_id("usr")), identity.get_identity("../internal/v1/clients/x"),
    ]


@pytest.fixture
def real_identity(pg, env):
    """The identity service in process, reached by HttpIdentityClient as user-profile reaches it."""
    from aalai_identity import MIGRATIONS_DIR as IDENTITY_MIGRATIONS
    from aalai_identity.main import build_app as build_identity
    from aalai_identity.settings import IdentitySettings

    url = pg.create_database()
    apply_migrations(url, [IDENTITY_MIGRATIONS])
    settings = IdentitySettings(service_name="identity", port=0, env="test", database_url=url,
                                keys_dir=env["keys"], services_file=env["settings"].services_file,
                                id_domain="id.aalai.test", public_base_url="https://id.aalai.test")
    kv = MemoryKV()
    app = build_identity(settings, kv=kv, verifier=TestIssuer().verifier(kv))
    service = TestClient(app, raise_server_exceptions=False)
    sent = []

    def forward(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        r = service.request(request.method, request.url.raw_path.decode(), content=request.content,
                            headers=request.headers)
        return httpx.Response(r.status_code, content=r.content, headers=r.headers)

    def person(*identifiers: dict) -> str:
        """Someone registered through authentication, holding ``identifiers``."""
        auth = {"Authorization": "Bearer " + ServiceSigner("authentication", env["keys"]).token("identity")}
        first, *more = identifiers
        resp = service.post("/internal/v1/identities", json={"kind": "user", "identifier": first}, headers=auth)
        assert resp.status_code == 201, resp.text
        for identifier in more:
            added = service.post(f"/internal/v1/identities/{resp.json()['id']}/identifiers", json=identifier,
                                 headers=auth)
            assert added.status_code == 201, added.text
        return resp.json()["id"]

    client = HttpIdentityClient(ServiceSigner("user-profile", env["keys"]),
                                ServiceDirectory.load(env["settings"].services_file),
                                transport=httpx.MockTransport(forward))
    yield {"client": client, "person": person, "sent": sent}
    app.state.db.dispose()


def test_fake_identity_mirrors_identity_internal_api(env, real_identity):
    person = real_identity["person"]
    both = person({"type": "mobile", "value": "+91 98765 43210"}, {"type": "email", "value": "guardian@example.test"})
    email_only = person({"type": "email", "value": "parent@example.test"})
    fake = env["identity"]
    real_answers = _identity_script(real_identity["client"], both, email_only)
    assert real_answers == _identity_script(fake, fake.add_person(("mobile", "email")), fake.add_person(("email",)))
    assert real_answers[6] == ["email", "mobile"] and real_answers[7] == ["email"]
    assert not any(".." in path for path in real_identity["sent"])  # a bad id never reaches a path


@pytest.mark.parametrize("failure", [
    lambda request: httpx.Response(500, json={"error": {"code": "internal_error", "message": "x"}}),
    lambda request: httpx.Response(503, text="down"),
    lambda request: (_ for _ in ()).throw(httpx.ConnectError("refused", request=request)),
])
def test_identity_outage_is_503_identity_unavailable(env, failure):
    client = HttpIdentityClient(ServiceSigner("user-profile", env["keys"]),
                                ServiceDirectory.load(env["settings"].services_file),
                                transport=httpx.MockTransport(failure), retries=0)
    for call in (client.create_user_identity, lambda: client.get_identity(new_id("usr"))):
        with pytest.raises(ServiceUnavailable) as e:
            call()
        assert (e.value.status, e.value.code) == (503, "identity_unavailable")
    env["identity"].down = True
    for call in (env["identity"].create_user_identity, lambda: env["identity"].get_identity(new_id("usr"))):
        with pytest.raises(ServiceUnavailable) as e:
            call()
        assert e.value.code == "identity_unavailable"


# Identity refusing user-profile (the guardian check is a GET, the mint a POST). A GET's 404 is not here: a missing
# guardian is refused as identity_inactive.
REFUSALS = ([(status, "GET") for status in (401, 403, 422, 429)]
            + [(status, "POST") for status in (401, 403, 404, 422, 429)])


@pytest.mark.parametrize("status, refused", REFUSALS, ids=[f"{m}-{s}" for s, m in REFUSALS])
def test_an_identity_refusal_is_503_identity_unavailable(env, caplog, status, refused):
    """A refusal by identity is identity failing to do what user-profile must ask of it, not anything the person
    did: they get the outage's answer, and the log keeps identity's status and code, nothing of the request."""
    holder = new_id("usr")

    def identity(request: httpx.Request) -> httpx.Response:
        if request.method == refused:
            return httpx.Response(status, json={"error": {"code": "refused_by_identity",
                                                          "message": "Identity will not do this for user-profile"}})
        if request.method == "GET":
            return httpx.Response(200, json={"id": holder, "kind": "user", "did": "did:web:id.aalai.test:id:x",
                                             "status": "active", "verified": ["mobile"]})
        return httpx.Response(201, json={"id": new_id("usr"), "did": "did:web:id.aalai.test:id:y", "kind": "user"})

    client = HttpIdentityClient(ServiceSigner("user-profile", env["keys"]),
                                ServiceDirectory.load(env["settings"].services_file),
                                transport=httpx.MockTransport(identity))
    env["app"].state.identity = client
    env["app"].state.guardian_verifier = SelfDeclarationVerifier(client, env["clock"], "test")
    caplog.set_level(logging.WARNING)
    resp = _add(env, env["user_auth"](holder), key="k1")
    _refused(resp, 503, "identity_unavailable")
    error = resp.json()["error"]
    assert not any(name in error["message"].lower() for name in json.loads(env["settings"].services_file.read_text()))
    assert error["details"] == {} and "refused_by_identity" not in resp.text and "will not" not in resp.text
    [line] = [r.getMessage() for r in caplog.records if r.name == "aalai.user_profile.identity"]
    assert str(status) in line and "refused_by_identity" in line
    assert holder not in caplog.text and "will not" not in caplog.text and "Anu" not in caplog.text
    _nothing_written(env)
    assert [r["reason"] for r in _audits(env)] == ["identity_unavailable"]
