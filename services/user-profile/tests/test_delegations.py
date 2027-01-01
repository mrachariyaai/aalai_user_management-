"""Family delegates: an adult invites someone by a one-time code, and that person accepts it, signed in. The code is
shown once and kept only as its hash, a refused accept leaves the invite usable, and either side can end the link."""
import hashlib
import json
import logging
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier

from fastapi.routing import APIRoute, iter_route_contexts
from sqlalchemy import text

from aalai_common.access import AccessClass, route_access
from aalai_common.ids import is_valid_id, new_id
from aalai_common.tokens import SessionRevocations
from aalai_user_profile import delegations

URL = "/v1/users/me/delegations"
ACCEPT = f"{URL}:accept"
TTL = 259_200  # 72 hours
T0 = 1_800_000_000.0
EVIDENCE = {"method": "self_declaration", "adult": True, "guardian": True}
EMPTY = {"delegates": [], "delegated_to_me": [], "invites": []}


def _rows(env, sql, **params):
    with env["db"].transaction() as conn:
        return conn.execute(text(sql), params).all()


def _outbox(env, type):
    return [r.data for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _audits(env, action=None):
    return [r for r in _outbox(env, "audit.recorded") if action is None or r["action"] == action]


def _triggers(env):
    return [r["details"]["trigger"] for r in _audits(env, "user_profile.account.created")]


def _person(env, name=None):
    """A signed-in person: their AALAI ID and token. With a ``name``, their account exists and has that name."""
    person = new_id("usr")
    auth = env["user_auth"](person)
    if name is not None:
        resp = env["client"].patch("/v1/users/me", json={"display_name": name}, headers=auth)
        assert resp.status_code == 200, resp.text
    return person, auth


def _invite(env, auth):
    resp = env["client"].post(URL, json={}, headers=auth)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _accept(env, auth, code):
    return env["client"].post(ACCEPT, json={"invite_code": code}, headers=auth)


def _accepted(env, auth, code):
    resp = _accept(env, auth, code)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _list(env, auth):
    resp = env["client"].get(URL, headers=auth)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _delete(env, auth, delegation_id):
    return env["client"].delete(f"{URL}/{delegation_id}", headers=auth)


def _refused(resp, status, code):
    assert resp.status_code == status and resp.json()["error"]["code"] == code, resp.text


def _at(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _invite_ids(env, auth):
    return [i["invite_id"] for i in _list(env, auth)["invites"]]


def _assert_nowhere(env, *values):
    """No text or JSON column of the database holds any of ``values``."""
    columns = _rows(env, "select table_schema, table_name, column_name from information_schema.columns"
                         " where data_type in ('text', 'jsonb', 'character varying')"
                         " and table_schema not in ('pg_catalog', 'information_schema')")
    assert {"users", "dependents", "delegation_invites", "event_outbox"} <= {c.table_name for c in columns}
    for schema, table, column in columns:
        for (stored,) in _rows(env, f'select "{column}"::text from "{schema}"."{table}"'):
            for value in values:
                assert value not in (stored or ""), (table, column)


def test_invite_accept_and_both_sides_list_it(env):
    adult, adult_auth = _person(env, "Lakshmi Iyer")
    delegate, delegate_auth = _person(env)  # no account yet: accepting creates it
    env["clock"].now = T0
    invite = _invite(env, adult_auth)
    assert set(invite) == {"invite_id", "invite_code", "expires_at"} and is_valid_id(invite["invite_id"], "dli")
    assert _instant(invite["expires_at"]) == _at(T0 + TTL)  # 72 hours on the app's clock
    [listed] = _list(env, adult_auth)["invites"]
    assert listed == {"invite_id": invite["invite_id"], "created_at": listed["created_at"],
                      "expires_at": invite["expires_at"]}
    assert _instant(listed["created_at"]) == _at(T0)

    env["clock"].now = T0 + 3600
    link = _accepted(env, delegate_auth, invite["invite_code"])
    assert is_valid_id(link["link_id"], "dep")
    assert link == {"link_id": link["link_id"], "type": "family_delegate",
                    "grantor": {"aalai_id": adult, "display_name": "Lakshmi Iyer"}, "created_at": link["created_at"]}
    assert _instant(link["created_at"]) == _at(T0 + 3600)
    # The delegate holds the link, and the adult who chose them is its dependent.
    assert _rows(env, "select type, holder_id, dependent_id, status from dependents") == [
        ("family_delegate", delegate, adult, "active")]
    assert _rows(env, "select accepted_link_id from delegation_invites") == [(link["link_id"],)]
    assert _triggers(env) == ["request", "request"]  # the adult's account, then the delegate's
    mine = {"link_id": link["link_id"], "delegate": {"aalai_id": delegate, "display_name": None},
            "created_at": link["created_at"]}
    assert _list(env, adult_auth) == {**EMPTY, "delegates": [mine]}  # the invite is used: no longer listed
    assert _list(env, delegate_auth) == {**EMPTY, "delegated_to_me": [
        {"link_id": link["link_id"], "grantor": link["grantor"], "created_at": link["created_at"]}]}
    # Each side sees the other's display name as it is now.
    assert env["client"].patch("/v1/users/me", json={"display_name": "Arjun Iyer"},
                               headers=delegate_auth).status_code == 200
    assert _list(env, adult_auth)["delegates"][0]["delegate"] == {"aalai_id": delegate, "display_name": "Arjun Iyer"}

    assert _outbox(env, "dependent.linked") == [
        {"link_id": link["link_id"], "type": "family_delegate", "holder_id": delegate, "dependent_id": adult}]
    [invited] = _audits(env, "user_profile.delegation.invited")
    assert (invited["actor_id"], invited["resource_type"], invited["resource_id"], invited["details"]) == (
        adult, "delegation_invite", invite["invite_id"], {})
    [accepted] = _audits(env, "user_profile.delegation.accepted")
    assert (accepted["actor_id"], accepted["resource_type"], accepted["resource_id"], accepted["details"]) == (
        delegate, "dependent_link", link["link_id"], {"type": "family_delegate"})
    assert invited["subject_pseudonym"] is None and accepted["subject_pseudonym"] is None
    assert adult not in json.dumps(accepted)  # the other side's AALAI ID is in no record of the delegate's


def test_invite_code_is_shown_once_and_stored_only_as_a_hash(env, caplog):
    # Values of five or more characters: a shorter one could turn up by chance inside base64 ciphertext.
    caplog.set_level(logging.DEBUG)
    _, adult_auth = _person(env, "Lakshmi Iyer")
    _, delegate_auth = _person(env, "Arjun Iyer")
    invite = _invite(env, adult_auth)
    code = invite["invite_code"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", code)  # 32 random bytes, URL-safe
    assert _rows(env, "select code_hash from delegation_invites") == [(hashlib.sha256(code.encode()).hexdigest(),)]
    assert code not in json.dumps(_list(env, adult_auth))  # shown once, when it was made
    link = _accepted(env, delegate_auth, code)
    _refused(_accept(env, delegate_auth, code), 404, "invite_not_found")  # and it works once
    for auth in (adult_auth, delegate_auth):
        assert code not in json.dumps(_list(env, auth))
    assert _delete(env, delegate_auth, link["link_id"]).status_code == 204
    cancelled = _invite(env, adult_auth)
    assert _delete(env, adult_auth, cancelled["invite_id"]).status_code == 204
    values = (code, cancelled["invite_code"], "Lakshmi", "Arjun")
    _assert_nowhere(env, *values)  # no column, no event and no audit record of the outbox holds them
    for value in values:
        assert value not in caplog.text


def test_invite_expires_after_72_hours(env):
    assert env["settings"].delegation_invite_ttl_s == TTL
    _, adult_auth = _person(env)
    env["clock"].now = T0
    on_time, late = _invite(env, adult_auth), _invite(env, adult_auth)
    env["clock"].now = T0 + TTL - 1
    _accepted(env, _person(env)[1], on_time["invite_code"])
    assert _invite_ids(env, adult_auth) == [late["invite_id"]]
    env["clock"].now = T0 + TTL
    _refused(_accept(env, _person(env)[1], late["invite_code"]), 404, "invite_not_found")
    # An expired invite is listed nowhere and cancelled by nobody.
    assert _list(env, adult_auth)["invites"] == []
    _refused(_delete(env, adult_auth, late["invite_id"]), 404, "not_found")
    assert _rows(env, "select accepted_at, cancelled_at from delegation_invites where id = :id",
                 id=late["invite_id"]) == [(None, None)]


def test_invite_refusals_do_not_consume_it(env):
    adult, adult_auth = _person(env)
    invite = _invite(env, adult_auth)
    _refused(_accept(env, adult_auth, invite["invite_code"]), 409, "cannot_delegate_to_self")
    assert _invite_ids(env, adult_auth) == [invite["invite_id"]]  # still open
    assert _rows(env, "select 1 from dependents") == [] and _outbox(env, "dependent.linked") == []
    last = _audits(env)[-1]  # the request's own record: the refusal wrote nothing else
    assert (last["action"], last["reason"]) == (f"http.POST {ACCEPT}", "cannot_delegate_to_self")
    other, other_auth = _person(env)
    link = _accepted(env, other_auth, invite["invite_code"])
    assert link["grantor"]["aalai_id"] == adult
    assert _rows(env, "select holder_id from dependents") == [(other,)]


def test_a_code_pasted_with_whitespace_around_it_is_accepted(env):
    adult, adult_auth = _person(env, "Lakshmi Iyer")
    _, delegate_auth = _person(env)
    code = _invite(env, adult_auth)["invite_code"]
    _refused(_accept(env, delegate_auth, f"{code[:20]} {code[20:]}"), 404, "invite_not_found")  # inside: no code
    link = _accepted(env, delegate_auth, f" {code}\n")
    assert link["grantor"] == {"aalai_id": adult, "display_name": "Lakshmi Iyer"}


def test_already_delegated_is_409_and_leaves_the_invite_open(env):
    adult, adult_auth = _person(env)
    delegate, delegate_auth = _person(env)
    first, second = _invite(env, adult_auth), _invite(env, adult_auth)
    _accepted(env, delegate_auth, first["invite_code"])
    _refused(_accept(env, delegate_auth, second["invite_code"]), 409, "already_delegated")
    assert _invite_ids(env, adult_auth) == [second["invite_id"]]
    assert len(_rows(env, "select 1 from dependents")) == 1 and len(_outbox(env, "dependent.linked")) == 1
    someone, someone_auth = _person(env)
    _accepted(env, someone_auth, second["invite_code"])  # still usable, by someone else
    # A link runs one way: the adult may also become the delegate of their own delegate.
    _accepted(env, adult_auth, _invite(env, delegate_auth)["invite_code"])
    mine = _list(env, adult_auth)
    assert [d["delegate"]["aalai_id"] for d in mine["delegates"]] == [delegate, someone]
    assert [d["grantor"]["aalai_id"] for d in mine["delegated_to_me"]] == [delegate]


def test_unknown_used_cancelled_or_expired_code_is_one_404(env, monkeypatch):
    _, adult_auth = _person(env)
    env["clock"].now = T0 - TTL
    expired = _invite(env, adult_auth)  # it expires at T0
    env["clock"].now = T0
    used, cancelled = _invite(env, adult_auth), _invite(env, adult_auth)
    _accepted(env, _person(env)[1], used["invite_code"])
    assert _delete(env, adult_auth, cancelled["invite_id"]).status_code == 204
    hashed = []
    real = delegations.code_hash
    monkeypatch.setattr(delegations, "code_hash", lambda code: hashed.append(len(code)) or real(code))
    caller, auth = _person(env)
    links = _rows(env, "select id, status from dependents")
    codes = {"unknown": secrets.token_urlsafe(32), "used": used["invite_code"], "cancelled": cancelled["invite_code"],
             "expired": expired["invite_code"], "100 characters": "k" * 100, "101 characters": "k" * 101,
             "10 000 characters": "k" * 10_000, "empty": "", "not ASCII": "\u0d15" * 43}
    bodies = {}
    for what, code in codes.items():
        resp = _accept(env, auth, code)
        _refused(resp, 404, "invite_not_found")
        assert not code or code[:43] not in resp.text, what
        error = resp.json()["error"]
        assert error.pop("request_id"), what
        bodies[what] = error
    raw = b'{"invite_code": "\\ud800"}'  # a lone surrogate, which no code can hold
    resp = env["client"].post(ACCEPT, content=raw, headers={**auth, "Content-Type": "application/json"})
    _refused(resp, 404, "invite_not_found")
    bodies["lone surrogate"] = {k: v for k, v in resp.json()["error"].items() if k != "request_id"}
    assert all(body == bodies["unknown"] for body in bodies.values()), bodies
    assert sorted(hashed) == [0, 43, 43, 43, 43, 100]  # nothing over 100 characters, nor anything not ASCII, is hashed
    assert _rows(env, "select id, status from dependents") == links
    assert _rows(env, "select 1 from users where id = :id", id=caller) == []  # not even the caller's account


def test_concurrent_accepts_make_one_link(env):
    adult, adult_auth = _person(env)
    invite = _invite(env, adult_auth)
    people = [_person(env) for _ in range(5)]
    start = Barrier(5)

    def accept(person):
        start.wait()
        return _accept(env, person[1], invite["invite_code"])

    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(accept, people))
    assert sorted(r.status_code for r in replies) == [201, 404, 404, 404, 404], [r.text for r in replies]
    assert {r.json()["error"]["code"] for r in replies if r.status_code == 404} == {"invite_not_found"}
    [(winner, _)] = [person for person, r in zip(people, replies) if r.status_code == 201]
    [link_id] = [r.json()["link_id"] for r in replies if r.status_code == 201]
    assert _rows(env, "select id, holder_id, dependent_id from dependents") == [(link_id, winner, adult)]
    assert _rows(env, "select accepted_link_id from delegation_invites") == [(link_id,)]
    assert len(_outbox(env, "dependent.linked")) == 1 and len(_audits(env, "user_profile.delegation.accepted")) == 1
    assert {r.id for r in _rows(env, "select id from users")} == {adult, winner}  # the others wrote nothing


def test_one_person_accepting_two_invites_of_one_adult_at_once_makes_one_link(env):
    """Each accept locks its own invite: the adult's lock, held before the existing link is looked for, lets one
    through. The other is 409 already_delegated, never a lost race on the one-active-link index."""
    adult, adult_auth = _person(env)
    # The delegate's account exists already: two first accepts would otherwise queue on creating it, not on the lock.
    delegate, delegate_auth = _person(env, "Arjun Iyer")
    for _ in range(5):
        invites = [_invite(env, adult_auth) for _ in range(2)]
        start = Barrier(2)

        def accept(invite):
            start.wait()
            return _accept(env, delegate_auth, invite["invite_code"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(accept, invites))
        assert sorted(r.status_code for r in replies) == [201, 409], [r.text for r in replies]
        [refused] = [r for r in replies if r.status_code == 409]
        _refused(refused, 409, "already_delegated")
        [link] = _list(env, adult_auth)["delegates"]
        assert _delete(env, adult_auth, link["link_id"]).status_code == 204
        for invite in invites:  # leave no open invite behind for the next round
            _delete(env, adult_auth, invite["invite_id"])
    assert _rows(env, "select count(*) from dependents where status = 'active'") == [(0,)]


def _accept_in_a_ring_at_once(env, monkeypatch, *, size, rounds):
    """``rounds`` times, ``size`` new people, each with an account and an open invite, accept one another's invites at
    once: each accepts the next one's, and the last accepts the first's. Each accept is held, with its grantor's row
    locked, until every accept of the ring holds its own, so that all the links are inserted while those locks are
    held. A link insert's foreign-key check then takes a key-share lock on the accepting person's own row, which the
    accept before it in the ring holds as its grantor's. Every accept must still make its link."""
    rings = []
    for _ in range(rounds):
        people = [_person(env) for _ in range(size)]
        rings.append(([person for person, _ in people], [auth for _, auth in people],
                      [_invite(env, auth) for _, auth in people]))
    real, gate = delegations.lock_holder, {}

    def lock_then_wait_for_the_ring(conn, holder_id):
        real(conn, holder_id)
        gate["locked"].append(holder_id)
        gate["every_grantor_locked"].wait()

    monkeypatch.setattr(delegations, "lock_holder", lock_then_wait_for_the_ring)
    made = []
    for ids, auths, invites in rings:
        gate.update(locked=[], every_grantor_locked=Barrier(size, timeout=5))

        def accept(i):
            return _accept(env, auths[i], invites[(i + 1) % size]["invite_code"])

        with ThreadPoolExecutor(max_workers=size) as pool:
            replies = list(pool.map(accept, range(size)))
        assert [r.status_code for r in replies] == [201] * size, [r.text for r in replies]
        assert sorted(gate["locked"]) == sorted(ids)  # every accept was held there, its grantor locked
        assert [r.json()["grantor"]["aalai_id"] for r in replies] == ids[1:] + ids[:1]
        made += [(r.json()["link_id"], ids[i], ids[(i + 1) % size]) for i, r in enumerate(replies)]
        assert sorted(map(tuple, _rows(env, "select id, holder_id, dependent_id from dependents"
                                            " where type = 'family_delegate' and status = 'active'"))) == sorted(made)
        assert sorted(map(tuple, _rows(env, "select accepted_link_id, dependent_id from delegation_invites"
                                            " where accepted_link_id is not null"))) == sorted(
            (link_id, grantor) for link_id, _, grantor in made)
        assert sorted((e["link_id"], e["holder_id"], e["dependent_id"])
                      for e in _outbox(env, "dependent.linked")) == sorted(made)


def test_two_people_accepting_each_others_invites_at_once_both_get_a_link(env, monkeypatch):
    """X accepts Y's invite while Y accepts X's. Each accept holds its grantor's ``users`` row, and its link insert
    checks the ``holder_id`` foreign key with a key-share lock on the accepting person's own row: the row the other
    accept holds. Were the grantor's lock to block that check, each accept would wait on the other, and PostgreSQL
    would end one of them as a deadlock, a 500."""
    _accept_in_a_ring_at_once(env, monkeypatch, size=2, rounds=5)


def test_three_people_accepting_invites_in_a_ring_at_once_all_get_links(env, monkeypatch):
    """A accepts B's invite, B accepts C's and C accepts A's, all at once. No two of them accept each other's
    invites, yet each accept's foreign-key check needs the row that the accept before it holds."""
    _accept_in_a_ring_at_once(env, monkeypatch, size=3, rounds=3)


def test_either_side_can_end_the_link(env):
    adult, adult_auth = _person(env)
    first, first_auth = _person(env)
    second, second_auth = _person(env)
    revoked = _accepted(env, first_auth, _invite(env, adult_auth)["invite_code"])
    resigned = _accepted(env, second_auth, _invite(env, adult_auth)["invite_code"])
    env["clock"].now = T0 + 60
    resp = _delete(env, adult_auth, revoked["link_id"])
    assert resp.status_code == 204 and resp.content == b"", resp.text
    assert _delete(env, second_auth, resigned["link_id"]).status_code == 204
    assert _outbox(env, "dependent.unlinked") == [
        {"link_id": revoked["link_id"], "type": "family_delegate", "holder_id": first, "dependent_id": adult,
         "reason": "revoked"},
        {"link_id": resigned["link_id"], "type": "family_delegate", "holder_id": second, "dependent_id": adult,
         "reason": "resigned"}]
    ended = [(r["actor_id"], r["resource_type"], r["resource_id"], r["details"])
             for r in _audits(env, "user_profile.delegation.ended")]
    assert ended == [(adult, "dependent_link", revoked["link_id"], {"reason": "revoked"}),
                     (second, "dependent_link", resigned["link_id"], {"reason": "resigned"})]
    stored = _rows(env, "select id, status, end_reason, ended_at from dependents order by created_at, id")
    assert stored == [(revoked["link_id"], "ended", "revoked", _at(T0 + 60)),
                      (resigned["link_id"], "ended", "resigned", _at(T0 + 60))]
    for auth in (adult_auth, first_auth, second_auth):
        assert _list(env, auth) == EMPTY

    kept = _accepted(env, first_auth, _invite(env, adult_auth)["invite_code"])  # an ended link blocks no new one
    _, third_auth = _person(env)
    for auth, link_id in ((third_auth, kept["link_id"]), (adult_auth, revoked["link_id"]),
                          (first_auth, revoked["link_id"]), (second_auth, resigned["link_id"])):
        _refused(_delete(env, auth, link_id), 404, "not_found")
    assert [d["link_id"] for d in _list(env, adult_auth)["delegates"]] == [kept["link_id"]]
    assert len(_outbox(env, "dependent.unlinked")) == 2


def test_an_end_waits_for_one_in_progress_and_then_finds_the_link_ended(env):
    """``end_delegation`` locks the link before it checks it: an end that lands while another holds the link waits,
    then finds it ended and answers 404, so the link is ended, and announced, once."""
    _, adult_auth = _person(env)
    _, delegate_auth = _person(env)
    link_id = _accepted(env, delegate_auth, _invite(env, adult_auth)["invite_code"])["link_id"]
    pool = ThreadPoolExecutor(max_workers=1)
    with env["db"].transaction() as conn:  # the delegate's own end, in progress
        conn.execute(text("select 1 from dependents where id = :id for update"), {"id": link_id})
        racing = pool.submit(_delete, env, adult_auth, link_id)
        time.sleep(0.3)
        assert not racing.done()  # waiting for the link
        conn.execute(text("update dependents set status = 'ended', ended_at = now(), end_reason = 'resigned'"
                          " where id = :id"), {"id": link_id})
    _refused(racing.result(timeout=10), 404, "not_found")
    pool.shutdown()
    assert _outbox(env, "dependent.unlinked") == [] and _audits(env, "user_profile.delegation.ended") == []
    assert _rows(env, "select end_reason from dependents") == [("resigned",)]


def test_cancel_an_open_invite(env):
    adult, adult_auth = _person(env)
    invite, kept = _invite(env, adult_auth), _invite(env, adult_auth)
    _, other_auth = _person(env)
    _refused(_delete(env, other_auth, invite["invite_id"]), 404, "not_found")  # someone else's is as unknown
    resp = _delete(env, adult_auth, invite["invite_id"])
    assert resp.status_code == 204 and resp.content == b"", resp.text
    [record] = _audits(env, "user_profile.delegation.invite_cancelled")
    assert (record["actor_id"], record["resource_type"], record["resource_id"], record["details"]) == (
        adult, "delegation_invite", invite["invite_id"], {})
    assert _invite_ids(env, adult_auth) == [kept["invite_id"]]
    _refused(_accept(env, other_auth, invite["invite_code"]), 404, "invite_not_found")
    _refused(_delete(env, adult_auth, invite["invite_id"]), 404, "not_found")  # cancelled already
    _accepted(env, other_auth, kept["invite_code"])
    _refused(_delete(env, adult_auth, kept["invite_id"]), 404, "not_found")  # used: there is nothing to cancel
    assert len(_audits(env, "user_profile.delegation.invite_cancelled")) == 1
    assert _outbox(env, "dependent.unlinked") == [] and len(_outbox(env, "dependent.linked")) == 1


def test_delete_answers_404_for_anything_but_an_open_invite_or_a_link_of_the_callers(env):
    _, auth = _person(env)
    for delegation_id in ("x", "dli_", "dep_", new_id("dli"), new_id("dep"), new_id("usr"), "DLI_01J",
                          "dli_%2e%2e", "dep_" + "A" * 26):
        _refused(_delete(env, auth, delegation_id), 404, "not_found")
    assert [r["action"] for r in _audits(env)] == [f"http.DELETE {URL}/{{id}}"] * 9  # the template, never the ID


def test_invite_and_delegate_limits(env):
    adult, adult_auth = _person(env)
    assert (env["settings"].max_open_invites, env["settings"].max_delegates) == (10, 10)
    invites = [_invite(env, adult_auth) for _ in range(10)]
    _refused(env["client"].post(URL, json={}, headers=adult_auth), 409, "invite_limit")
    assert len(_list(env, adult_auth)["invites"]) == 10
    for invite in invites[:9]:  # nine delegates, one open invite
        _accepted(env, _person(env)[1], invite["invite_code"])
    spare = _invite(env, adult_auth)
    _accepted(env, _person(env)[1], invites[9]["invite_code"])  # the tenth delegate
    eleventh, eleventh_auth = _person(env)
    _refused(_accept(env, eleventh_auth, spare["invite_code"]), 409, "delegate_limit")
    assert _invite_ids(env, adult_auth) == [spare["invite_id"]]  # the invite stays open
    _refused(env["client"].post(URL, json={}, headers=adult_auth), 409, "delegate_limit")
    assert len(_list(env, adult_auth)["delegates"]) == 10
    # Once a delegate resigns there is room again, and the same invite works.
    delegates = _list(env, adult_auth)["delegates"]
    resigning = env["user_auth"](delegates[0]["delegate"]["aalai_id"])
    assert _delete(env, resigning, delegates[0]["link_id"]).status_code == 204
    assert _accepted(env, eleventh_auth, spare["invite_code"])["grantor"]["aalai_id"] == adult
    # Each person's limits are their own.
    _, other_auth = _person(env)
    _invite(env, other_auth)


def test_only_open_invites_count_against_the_invite_limit(env):
    _, adult_auth = _person(env)
    env["clock"].now = T0
    invites = [_invite(env, adult_auth) for _ in range(10)]
    _refused(env["client"].post(URL, json={}, headers=adult_auth), 409, "invite_limit")
    assert _delete(env, adult_auth, invites[0]["invite_id"]).status_code == 204  # a cancelled one makes room
    replacement = _invite(env, adult_auth)
    _accepted(env, _person(env)[1], invites[1]["invite_code"])  # so does a used one
    _invite(env, adult_auth)
    _refused(env["client"].post(URL, json={}, headers=adult_auth), 409, "invite_limit")
    env["clock"].now = T0 + TTL  # and expired ones all count for nothing
    fresh = [_invite(env, adult_auth) for _ in range(10)]
    assert set(_invite_ids(env, adult_auth)) == {i["invite_id"] for i in fresh}
    assert replacement["invite_id"] not in _invite_ids(env, adult_auth)


def test_delegate_limit_is_checked_before_the_invite_limit(env):
    _, adult_auth = _person(env)
    invites = [_invite(env, adult_auth) for _ in range(3)]
    _accepted(env, _person(env)[1], invites[0]["invite_code"])
    # One delegate and two open invites: with both limits reached, the delegate limit answers.
    env["app"].state.settings = env["settings"].model_copy(update={"max_delegates": 1, "max_open_invites": 2})
    _refused(env["client"].post(URL, json={}, headers=adult_auth), 409, "delegate_limit")
    env["app"].state.settings = env["settings"].model_copy(update={"max_delegates": 2, "max_open_invites": 2})
    _refused(env["client"].post(URL, json={}, headers=adult_auth), 409, "invite_limit")


def test_concurrent_invites_stop_at_the_invite_limit(env):
    """Invites racing for the last open place: the adult's lock lets one in."""
    _, adult_auth = _person(env)
    for _ in range(9):
        _invite(env, adult_auth)
    start = Barrier(5)

    def invite(_):
        start.wait()
        return env["client"].post(URL, json={}, headers=adult_auth)

    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(invite, range(5)))
    assert sorted(r.status_code for r in replies) == [201, 409, 409, 409, 409], [r.text for r in replies]
    assert {r.json()["error"]["code"] for r in replies if r.status_code == 409} == {"invite_limit"}
    assert len(_list(env, adult_auth)["invites"]) == 10 and len(_rows(env, "select 1 from delegation_invites")) == 10


def test_concurrent_accepts_stop_at_the_delegate_limit(env):
    """Five people accept five of the adult's invites at once, for the last place: the adult's lock lets one in."""
    adult, adult_auth = _person(env)
    for invite in [_invite(env, adult_auth) for _ in range(9)]:
        _accepted(env, _person(env)[1], invite["invite_code"])
    invites = [_invite(env, adult_auth) for _ in range(5)]
    start = Barrier(5)

    def accept(invite):
        start.wait()
        return _accept(env, _person(env)[1], invite["invite_code"])

    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(accept, invites))
    assert sorted(r.status_code for r in replies) == [201, 409, 409, 409, 409], [r.text for r in replies]
    assert {r.json()["error"]["code"] for r in replies if r.status_code == 409} == {"delegate_limit"}
    assert len(_list(env, adult_auth)["delegates"]) == 10 and len(_list(env, adult_auth)["invites"]) == 4
    assert _rows(env, "select count(*) from dependents where dependent_id = :id", id=adult) == [(10,)]


def test_guardian_links_are_not_delegations(env):
    guardian = env["identity"].add_person()  # with a verified mobile
    guardian_auth = env["user_auth"](guardian)
    resp = env["client"].post("/v1/users/me/dependents", json={"display_name": "Anu Raman",
                                                               "guardian_evidence": EVIDENCE}, headers=guardian_auth)
    assert resp.status_code == 201, resp.text
    minor_link = resp.json()
    minor = minor_link["dependent"]["aalai_id"]
    adult, adult_auth = _person(env, "Lakshmi Iyer")
    delegation = _accepted(env, guardian_auth, _invite(env, adult_auth)["invite_code"])  # the guardian is a delegate
    assert _list(env, guardian_auth) == {**EMPTY, "delegated_to_me": [
        {"link_id": delegation["link_id"], "grantor": delegation["grantor"], "created_at": delegation["created_at"]}]}
    assert _list(env, env["user_auth"](minor)) == EMPTY
    for auth in (guardian_auth, env["user_auth"](minor), adult_auth):
        _refused(_delete(env, auth, minor_link["link_id"]), 404, "not_found")
    dependents = env["client"].get("/v1/users/me/dependents", headers=guardian_auth).json()["dependents"]
    assert dependents == [minor_link]  # still active, and the delegation is no dependent
    assert _outbox(env, "dependent.unlinked") == []


def test_a_delegation_cannot_be_edited_as_a_dependent(env):
    """The delegate holds the link and the adult is its dependent, but the dependent PATCH is a guardian's, for a
    minor: neither side can change the adult's account through it."""
    adult, adult_auth = _person(env, "Lakshmi Iyer")
    delegate, delegate_auth = _person(env, "Arjun Iyer")
    link = _accepted(env, delegate_auth, _invite(env, adult_auth)["invite_code"])
    for auth in (delegate_auth, adult_auth):
        resp = env["client"].patch(f"/v1/users/me/dependents/{link['link_id']}",
                                   json={"display_name": "Someone Else", "preferred_language": "hi"}, headers=auth)
        _refused(resp, 404, "not_found")
    account = env["client"].get("/v1/users/me", headers=adult_auth).json()
    assert (account["display_name"], account["preferred_language"]) == ("Lakshmi Iyer", "en")
    assert _outbox(env, "profile.updated") == [{"identity_id": adult, "fields": ["display_name"]},
                                              {"identity_id": delegate, "fields": ["display_name"]}]  # their own names
    assert _audits(env, "user_profile.dependent.updated") == []


def test_delegation_bodies_refuse_unknown_fields(env):
    _, auth = _person(env)
    for body in ({"scopes": ["read"]}, {"delegate": new_id("usr")}):  # a delegation records no scopes (P22)
        _refused(env["client"].post(URL, json=body, headers=auth), 422, "validation_failed")
    assert env["client"].post(URL, headers=auth).status_code == 201  # no body at all is the same as {}
    for body in ({}, {"invite_code": 5}, {"invite_code": None}, {"invite_code": "x", "scopes": ["read"]}):
        _refused(env["client"].post(ACCEPT, json=body, headers=auth), 422, "validation_failed")
    assert len(_rows(env, "select 1 from delegation_invites")) == 1 and _rows(env, "select 1 from dependents") == []


def test_listing_creates_no_account(env):
    stranger, auth = _person(env)
    assert _list(env, auth) == EMPTY
    assert _rows(env, "select 1 from users where id = :id", id=stranger) == []


# Every public route of the service, refusing every token that is not a signed-in person acting directly.

PUBLIC_ROUTES = {("GET", "/v1/users/me"), ("PATCH", "/v1/users/me"), ("PATCH", "/v1/users/me/preferences"),
                 ("POST", "/v1/users/me/dependents"), ("GET", "/v1/users/me/dependents"),
                 ("PATCH", "/v1/users/me/dependents/{link_id}"), ("POST", URL), ("GET", URL), ("POST", ACCEPT),
                 ("DELETE", URL + "/{id}")}


def _routes(app):
    """``(method, path, access classes)`` of every API route, included routers' too: iterating ``app.routes`` alone
    would miss those."""
    for context in iter_route_contexts(app.routes):
        route = context.original_route
        if isinstance(route, APIRoute):
            classes = {dependency.cls for dependency in route_access(route)}
            for method in route.methods:
                yield method, context.path, classes


def _not_the_person(env) -> dict:
    """Tokens that are not a signed-in person acting directly, each with the answer every public route gives it: one
    for each of ``direct_user``'s conditions, and a token signed out."""
    x = new_id("usr")
    SessionRevocations(env["kv"]).revoke("ses_gone")
    return {
        "agent": (env["user_auth"](x, kind="agent"), 403, "user_required"),
        "application": (env["user_auth"](x, client_id=new_id("app")), 403, "user_required"),
        "delegated": (env["user_auth"](x, act={"sub": new_id("agt")}), 403, "user_required"),
        "own_client": (env["user_auth"](x, client_id=x), 403, "user_required"),
        "business": (env["user_auth"](new_id("biz")), 403, "user_required"),
        "signed_out": (env["user_auth"](x, sid="ses_gone"), 401, "session_revoked"),
    }


def test_every_public_route_refuses_non_direct_users(env):
    routes = list(_routes(env["app"]))
    census = sorted((method, path) for method, path, classes in routes if classes == {AccessClass.SELF})
    # Every public route is the person's own (P11): a public route of another class, or of none, fails here.
    assert census == sorted((method, path) for method, path, _ in routes if path.startswith("/v1/"))
    assert PUBLIC_ROUTES <= set(census)  # the census reaches the included routers
    tokens = _not_the_person(env)
    for method, template in census:
        path = re.sub(r"\{\w+\}", lambda _: new_id("dep"), template)
        for who, (auth, status, code) in tokens.items():
            resp = env["client"].request(method, path, json={}, headers=auth)
            assert resp.status_code == status and resp.json()["error"]["code"] == code, (who, method, template,
                                                                                        resp.text)
    records = _audits(env)  # every refusal is audited
    assert len(records) == len(census) * len(tokens)
    assert all(r["result"] == "denied" for r in records)
    assert sorted(r["reason"] for r in records) == sorted(code for _, _, code in tokens.values() for _ in census)
    assert env["identity"].calls == []
    for table in ("users", "dependents", "delegation_invites"):
        assert _rows(env, f"select 1 from {table}") == [], table
    assert {r.type for r in _rows(env, "select type from event_outbox")} == {"audit.recorded"}
