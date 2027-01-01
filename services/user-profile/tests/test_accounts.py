"""A person's account row: created once however the person arrives, encrypted, and only theirs."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import text

from aalai_common.access import unclassified_routes
from aalai_common.events import make_event
from aalai_common.ids import new_id
from aalai_common.tokens import SessionRevocations

READ_KEYS = {"aalai_id", "display_name", "preferred_language", "preferences", "created_at", "updated_at"}
DEFAULTS = {"display_name": None, "preferred_language": "en",
            "preferences": {"channels": ["in_app", "email", "sms"], "quiet_hours": None,
                            "notification_opt_outs": []}}


def _rows(env, sql, **params):
    with env["db"].transaction() as conn:
        return conn.execute(text(sql), params).all()


def _audits(env, action=None):
    records = [r.data for r in _rows(env, "select data from event_outbox where type = 'audit.recorded' order by seq")]
    return [r for r in records if action is None or r["action"] == action]


def _created(env):
    return _audits(env, "user_profile.account.created")


def _registered(identity_id, source="identity"):
    return make_event(source, "user.registered", {"identity_id": identity_id})


def _me(env, sub, **claims):
    return env["client"].get("/v1/users/me", headers=env["user_auth"](sub, **claims))


def _assert_defaults(resp, identity_id):
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert {k: body[k] for k in ("aalai_id", *DEFAULTS)} == {"aalai_id": identity_id, **DEFAULTS}


def test_user_registered_creates_the_account_with_defaults(env):
    x = new_id("usr")
    resp = env["deliver"](_registered(x))
    assert resp.status_code == 200, resp.text
    assert len(resp.json()["handled"]) == 1
    _assert_defaults(_me(env, x), x)
    [record] = _created(env)
    assert record["actor_type"] == "service" and record["actor_id"] == "user-profile"
    assert record["details"] == {"trigger": "user.registered"}
    assert record["resource_id"] is None and record["subject_pseudonym"] is None
    assert x not in str(record)


def test_user_registered_is_idempotent(env):
    x = new_id("usr")
    event = _registered(x)
    assert env["deliver"](event).status_code == 200
    assert env["deliver"](event).json() == {"handled": []}
    assert env["deliver"](_registered(x)).status_code == 200
    assert len(_rows(env, "select 1 from users")) == 1
    assert len(_rows(env, "select 1 from user_preferences")) == 1
    assert len(_created(env)) == 1


def test_user_registered_from_another_source_rejected(env):
    resp = env["deliver"](_registered(new_id("usr"), source="probe"))
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "source_mismatch", resp.text
    assert _rows(env, "select 1 from users") == []


@pytest.mark.parametrize("data", [{}, {"identity_id": new_id("biz")}, {"identity_id": 5}])
def test_user_registered_without_a_user_id_rejected(env, data):
    resp = env["deliver"](make_event("identity", "user.registered", data))
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_user_event", resp.text
    assert _rows(env, "select 1 from users") == []


def test_me_creates_the_account_on_first_read_and_audits_once(env):
    x = new_id("usr")
    _assert_defaults(_me(env, x), x)
    [record] = _created(env)
    assert record["details"] == {"trigger": "request"}
    assert record["actor_id"] == x and record["actor_type"] == "user"
    assert record["resource_id"] is None and record["subject_pseudonym"] is None
    written = len(_audits(env))
    _assert_defaults(_me(env, x), x)
    assert len(_audits(env)) == written
    assert env["deliver"](_registered(x)).status_code == 200
    assert len(_rows(env, "select 1 from users")) == 1
    assert len(_created(env)) == 1


def test_concurrent_first_reads_create_one_account(env):
    x = new_id("usr")
    headers = env["user_auth"](x)
    start = Barrier(10)

    def read(_):
        start.wait()
        return env["client"].get("/v1/users/me", headers=headers)

    with ThreadPoolExecutor(max_workers=10) as pool:
        replies = list(pool.map(read, range(10)))
    for resp in replies:
        _assert_defaults(resp, x)
    assert len(_rows(env, "select 1 from users")) == 1
    assert len(_created(env)) == 1


@pytest.mark.parametrize("who", ["no_token", "agent", "application", "own_client", "delegated",
                                 "business", "signed_out"])
def test_me_requires_a_direct_user(env, who):
    x = new_id("usr")
    headers = {
        "no_token": lambda: {},
        "agent": lambda: env["user_auth"](x, kind="agent"),
        "application": lambda: env["user_auth"](x, client_id=new_id("app")),
        # aalai_common lets a client that is the subject through: direct_user's own check refuses it
        "own_client": lambda: env["user_auth"](x, client_id=x),
        "delegated": lambda: env["user_auth"](x, act={"sub": new_id("agt")}),
        "business": lambda: env["user_auth"](new_id("biz")),
        "signed_out": lambda: env["user_auth"](x, sid="ses_gone"),
    }[who]()
    SessionRevocations(env["kv"]).revoke("ses_gone")
    resp = env["client"].get("/v1/users/me", headers=headers)
    status, code = {"no_token": (401, "unauthenticated"), "signed_out": (401, "session_revoked")}.get(
        who, (403, "user_required"))
    assert resp.status_code == status and resp.json()["error"]["code"] == code, resp.text
    [record] = _audits(env)
    assert record["result"] == "denied" and record["reason"] == code
    assert _rows(env, "select 1 from users") == []


def test_account_rows_are_encrypted_and_bound_to_their_identity(env):
    a, b = new_id("usr"), new_id("usr")
    for identity_id in (a, b):
        assert _me(env, identity_id).status_code == 200
    for sql in ("select account_enc from users", "select preferences_enc from user_preferences"):
        values = [r[0] for r in _rows(env, sql)]
        assert len(values) == 2 and all(v.startswith("v1.") for v in values)
    accounts = env["app"].state.accounts
    for table, column, key in (("users", "account_enc", "id"),
                               ("user_preferences", "preferences_enc", "identity_id")):
        with env["db"].engine.connect() as conn:  # never committed: each swap is tried on its own
            assert accounts.read(conn, b) is not None
            conn.execute(text(f"update {table} set {column} = (select {column} from {table} where {key} = :a)"
                              f" where {key} = :b"), {"a": a, "b": b})
            with pytest.raises(ValueError):
                accounts.read(conn, b)


def test_me_shows_no_contact_identifiers(env):
    body = _me(env, new_id("usr")).json()
    assert set(body) == READ_KEYS | {"sections"}
    assert set(body["preferences"]) == set(DEFAULTS["preferences"])


def test_subscribes_to_user_registered(env):
    assert env["app"].state.subscriptions == ["user.registered"]


def test_all_routes_classified(env):
    assert unclassified_routes(env["app"]) == []


def test_no_answer_is_stored_by_a_cache(env, monkeypatch):
    """Every answer holds account data, links or a code shown once, or says that one exists: none may be kept by a
    browser or a proxy, whatever the route or the answer, a 500 included."""
    x = new_id("usr")
    auth = env["user_auth"](x)
    client = env["client"]
    answers = [env["deliver"](_registered(x)),  # an internal route's
               client.get("/v1/users/me", headers=auth),
               client.post("/v1/users/me/delegations", json={}, headers=auth),
               client.get("/v1/users/me/dependents", headers=auth),
               client.get("/v1/users/me/delegations", headers=auth),
               client.get("/v1/users/me"),  # 401: no token
               client.patch(f"/v1/users/me/dependents/{new_id('dep')}", json={}, headers=auth),  # 404
               client.patch("/v1/users/me", json={"display_name": ""}, headers=auth),  # 422
               client.get("/v1/no-such-route", headers=auth)]
    monkeypatch.setattr(env["app"].state.accounts, "read", lambda *args: 1 / 0)
    answers.append(client.get("/v1/users/me", headers=auth))
    assert [r.status_code for r in answers] == [200, 200, 201, 200, 200, 401, 404, 422, 404, 500]
    assert [r.headers.get("cache-control") for r in answers] == ["no-store"] * len(answers)
