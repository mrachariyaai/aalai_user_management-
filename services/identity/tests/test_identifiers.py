import json
import logging
import threading

import pytest
from sqlalchemy import text

from aalai_common.ids import is_valid_id, new_id
from aalai_common.keys import FieldCipher, LocalKeyManager, blind_index
from aalai_identity.repo import pseudonym

MOBILE = "+91 98765 43210"
MOBILE_SPELLINGS = [MOBILE, "09876543210", "9876543210", "0091-98765-43210",
                    "+91 (0) 98765 43210", "0091 0 98765 43210"]  # the trunk 0 too
EMAIL = "User@Example.COM "
EMAIL_SPELLINGS = [EMAIL, "user@example.com"]
SPELLINGS = [("mobile", MOBILE_SPELLINGS), ("email", EMAIL_SPELLINGS)]
# Fragments of the values above (and of their masked-away parts) that must never leak.
SECRETS = ["9876543210", "98765 43210", "98765-43210", "user@example.com", "User@Example.COM"]


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).all()


def _count(env, table: str) -> int:
    return _rows(env, f"select count(*) as n from {table}")[0].n


def _audits(env, prefix: str = "identity.") -> list[dict]:
    rows = _rows(env, "select data from event_outbox where type = 'audit.recorded' order by seq")
    return [r.data for r in rows if r.data["action"].startswith(prefix)]


def _post(env, path: str, body: dict, caller: str = "authentication"):
    return env["client"].post(path, json=body, headers=env["service_auth"](caller))


def _create(env, type: str, value: str, kind: str = "user", caller: str = "authentication"):
    return _post(env, "/internal/v1/identities",
                 {"kind": kind, "identifier": {"type": type, "value": value}}, caller)


def _lookup(env, type: str, value: str):
    return _post(env, "/internal/v1/identifiers:lookup", {"type": type, "value": value})


def _add(env, identity_id: str, type: str, value: str):
    return _post(env, f"/internal/v1/identities/{identity_id}/identifiers", {"type": type, "value": value})


def _identifiers(env, identity_id: str) -> list[dict]:
    resp = env["client"].get("/v1/identity/me", headers=env["user_auth"](identity_id))
    assert resp.status_code == 200, resp.text
    return resp.json()["identifiers"]


def _remove(env, identity_id: str, credential_id: str, caller: str = "authentication"):
    """Removing an identifier is a factor change: authentication asks for it, once it allows it."""
    return env["client"].delete(f"/internal/v1/identities/{identity_id}/identifiers/{credential_id}",
                                headers=env["service_auth"](caller))


def _code(resp) -> str:
    return resp.json()["error"]["code"]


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


@pytest.mark.parametrize("type,spellings", SPELLINGS)
@pytest.mark.parametrize("first", [0, 1])
def test_create_with_identifier_and_lookup_by_any_spelling(env, type, spellings, first):
    created = _create(env, type, spellings[first])
    assert created.status_code == 201, created.text
    identity_id = created.json()["id"]
    other = env["create"]()["id"]
    for spelling in spellings:
        found = _lookup(env, type, spelling)
        assert found.status_code == 200, found.text
        assert found.json() == {"identity_id": identity_id, "status": "active"}
        taken = _create(env, type, spelling)
        assert taken.status_code == 409 and _code(taken) == "identifier_taken"
        assert _add(env, other, type, spelling).status_code == 409
        assert _add(env, identity_id, type, spelling).status_code == 200
    assert _count(env, "identity_credentials") == 1


def test_lookup_unknown_404_invalid_422_and_current_status(env):
    missing = _lookup(env, "email", "nobody@example.com")
    assert missing.status_code == 404 and _code(missing) == "not_found"
    for type, value in [("email", "not-an-email"), ("mobile", "12345"), ("fax", "9876543210"),
                        ("email", "\ud800@example.com")]:
        resp = _post_raw(env, "/internal/v1/identifiers:lookup", {"type": type, "value": value})
        assert resp.status_code == 422, resp.text
        assert value not in resp.text
    identity_id = _create(env, "mobile", MOBILE).json()["id"]
    with env["db"].transaction() as c:
        c.execute(text("update identities set status = 'suspended' where id = :id"), {"id": identity_id})
    assert _lookup(env, "mobile", MOBILE).json() == {"identity_id": identity_id, "status": "suspended"}


def _post_raw(env, path: str, body: dict):
    # json.dumps escapes a lone surrogate; the client's own encoder cannot send one.
    headers = {**env["service_auth"]("authentication"), "Content-Type": "application/json"}
    return env["client"].post(path, content=json.dumps(body), headers=headers)


def test_invalid_identifier_422_creates_nothing(env):
    resp = _create(env, "mobile", "12345")
    assert resp.status_code == 422 and _code(resp) == "invalid_identifier"
    assert "12345" not in resp.text
    assert _count(env, "identities") == 0
    identity_id = env["create"]()["id"]
    bad = _add(env, identity_id, "email", "nope")
    assert bad.status_code == 422 and _code(bad) == "invalid_identifier"
    assert _count(env, "identity_credentials") == 0


def test_identifier_taken_409(env):
    assert _create(env, "email", EMAIL).status_code == 201
    tables = ("identities", "pseudonym_secrets", "identity_credentials", "event_outbox")
    before = [_count(env, t) for t in tables]
    resp = _create(env, "email", "user@example.com")
    assert resp.status_code == 409 and _code(resp) == "identifier_taken"
    assert [_count(env, t) for t in tables] == before  # no identity, event or audit left behind


def test_identifier_only_from_authentication(env):
    resp = _create(env, "email", EMAIL, kind="business", caller="business-profile")
    assert resp.status_code == 403
    assert _count(env, "identities") == 0 and _count(env, "identity_credentials") == 0


def test_identifier_stored_encrypted_not_plaintext(env):
    identity_id = _create(env, "mobile", MOBILE).json()["id"]
    assert _add(env, identity_id, "email", EMAIL).status_code == 201
    tables = [r.tablename for r in _rows(env, "select tablename from pg_tables where schemaname = 'public'")]
    assert "identity_credentials" in tables
    for table in tables:
        for [row] in _rows(env, f'select t::text from "{table}" t'):
            assert not [s for s in SECRETS if s.lower() in row.lower()], table

    keys = LocalKeyManager.load_or_create(env["settings"].master_key_path)
    cipher = FieldCipher(keys.derive("identity:identifier:v1"))
    index_key = keys.derive("identity:identifier-index:v1")
    stored = {r.type: r for r in _rows(env, "select * from identity_credentials")}
    for type, normalized in [("mobile", "+919876543210"), ("email", "user@example.com")]:
        row = stored[type]
        assert is_valid_id(row.id, "idc")
        assert cipher.decrypt(row.value_enc, aad=f"{identity_id}:{type}") == normalized
        assert row.blind_index == blind_index(index_key, f"{type}:{normalized}")
        assert row.verified_at is not None


def test_me_shows_masked_identifiers_only(env):
    assert _identifiers(env, env["create"]()["id"]) == []
    identity_id = _create(env, "mobile", MOBILE).json()["id"]
    _add(env, identity_id, "email", EMAIL)
    _add(env, identity_id, "email", "second@example.org")
    listed = _identifiers(env, identity_id)
    assert all(set(i) == {"id", "type", "masked", "verified_at", "is_primary"} for i in listed)
    assert all(is_valid_id(i["id"], "idc") and i["verified_at"] for i in listed)
    assert [(i["type"], i["masked"], i["is_primary"]) for i in listed] == [
        ("mobile", "+91******3210", True),
        ("email", "u***@example.com", True),
        ("email", "s***@example.org", False)]


def test_add_identifier_idempotent_and_conflict(env):
    mine, other = env["create"]()["id"], env["create"]()["id"]
    first = _add(env, mine, "mobile", MOBILE)
    assert first.status_code == 201
    credential_id = first.json()["credential_id"]
    assert first.json() == {"credential_id": credential_id}
    again = _add(env, mine, "mobile", "09876543210")
    assert again.status_code == 200 and again.json() == {"credential_id": credential_id}
    conflict = _add(env, other, "mobile", "9876543210")
    assert conflict.status_code == 409 and _code(conflict) == "identifier_taken"
    assert _add(env, new_id("usr"), "email", EMAIL).status_code == 404
    assert _count(env, "identity_credentials") == 1
    assert len([a for a in _audits(env) if a["action"] == "identity.identifier.added"]) == 1


def test_concurrent_claims_of_one_identifier_never_500(env):
    ids = [env["create"]()["id"] for _ in range(6)]
    added = _together([lambda i=i: _add(env, i, "mobile", MOBILE) for i in ids])
    assert sorted(r.status_code for r in added) == [201] + [409] * 5
    created = _together([lambda: _create(env, "email", EMAIL) for _ in range(6)])
    assert sorted(r.status_code for r in created) == [201] + [409] * 5
    assert all(_code(r) == "identifier_taken" for r in added + created if r.status_code == 409)
    assert _count(env, "identities") == 7 and _count(env, "identity_credentials") == 2


def test_concurrent_first_additions_give_one_primary(env):
    identity_id = env["create"]()["id"]
    responses = _together([lambda n=n: _add(env, identity_id, "email", f"p{n}@example.com")
                           for n in range(6)])
    assert [r.status_code for r in responses] == [201] * 6
    assert sum(i["is_primary"] for i in _identifiers(env, identity_id)) == 1


def test_concurrent_removals_keep_the_last_identifier(env):
    identity_id = env["create"]()["id"]
    ids = [_add(env, identity_id, "email", f"p{n}@example.com").json()["credential_id"] for n in range(4)]
    responses = _together([lambda c=c: _remove(env, identity_id, c) for c in ids])
    assert sorted(r.status_code for r in responses) == [200, 200, 200, 409]
    [left] = _identifiers(env, identity_id)
    assert left["is_primary"]


def test_remove_primary_promotes_oldest_of_same_type(env):
    identity_id = env["create"]()["id"]
    a, m, b, c = [_add(env, identity_id, t, v).json()["credential_id"] for t, v in
                  [("email", "a@example.com"), ("mobile", MOBILE), ("email", "b@example.com"),
                   ("email", "c@example.com")]]
    removed = _remove(env, identity_id, c)  # not primary: nothing changes
    assert (removed.status_code, removed.json()) == (200, {"type": "email"})
    assert {i["id"] for i in _identifiers(env, identity_id) if i["is_primary"]} == {a, m}
    c = _add(env, identity_id, "email", "c@example.com").json()["credential_id"]
    assert _remove(env, identity_id, a).status_code == 200
    assert {i["id"]: i["is_primary"] for i in _identifiers(env, identity_id)} == {m: True, b: True, c: False}
    assert _lookup(env, "email", "a@example.com").status_code == 404


def test_remove_last_identifier_rejected_and_other_identity_404(env):
    mine = _create(env, "mobile", MOBILE).json()["id"]
    other = _create(env, "email", EMAIL).json()["id"]
    [credential] = _identifiers(env, mine)
    [theirs] = _identifiers(env, other)

    last = _remove(env, mine, credential["id"])
    assert last.status_code == 409 and _code(last) == "last_identifier"
    _add(env, mine, "email", "second@example.com")
    for identity_id, credential_id in ((mine, theirs["id"]), (mine, new_id("idc")), (new_id("usr"), theirs["id"])):
        unknown = _remove(env, identity_id, credential_id)  # another identity's is unknown to this one
        assert (unknown.status_code, _code(unknown)) == (404, "not_found")
    assert _identifiers(env, mine)[0] == credential and _identifiers(env, other) == [theirs]


def test_remove_identifier_requires_authentication_service_token(env):
    identity_id = env["create"]()["id"]
    ids = [_add(env, identity_id, "email", f"p{n}@example.com").json()["credential_id"] for n in range(2)]
    path = f"/internal/v1/identities/{identity_id}/identifiers/{ids[0]}"
    assert env["client"].delete(path).status_code == 401
    assert env["client"].delete(path, headers=env["user_auth"](identity_id)).status_code == 401
    for caller in ("business-profile", "probe"):
        refused = _remove(env, identity_id, ids[0], caller)
        assert (refused.status_code, _code(refused)) == (403, "service_not_allowed")
    assert len(_identifiers(env, identity_id)) == 2


def test_the_person_cannot_remove_an_identifier_at_identity(env):
    """Only through authentication, which guards it as a factor change (``DELETE /v1/auth/identifiers``)."""
    identity_id = env["create"]()["id"]
    ids = [_add(env, identity_id, "email", f"p{n}@example.com").json()["credential_id"] for n in range(2)]
    mfa = {"Authorization": "Bearer " + env["issuer"].token(identity_id, amr=["otp", "totp", "mfa"])}
    for headers in (env["user_auth"](identity_id), mfa):
        resp = env["client"].delete(f"/v1/identity/me/identifiers/{ids[0]}", headers=headers)
        assert resp.status_code in (404, 405), resp.text
    assert [i["id"] for i in _identifiers(env, identity_id)] == ids


def test_lookup_requires_authentication_service_token(env):
    identity_id = env["create"]()["id"]
    body = {"type": "mobile", "value": MOBILE}
    for path in ("/internal/v1/identifiers:lookup", f"/internal/v1/identities/{identity_id}/identifiers"):
        assert env["client"].post(path, json=body).status_code == 401
        assert env["client"].post(path, json=body, headers=env["user_auth"](identity_id)).status_code == 401
        for caller in ("business-profile", "probe"):
            assert _post(env, path, body, caller).status_code == 403
    assert _count(env, "identity_credentials") == 0


def test_audit_details_carry_no_identifier_values(env, caplog):
    caplog.set_level(logging.DEBUG)
    identity_id = _create(env, "mobile", MOBILE).json()["id"]
    email_id = _add(env, identity_id, "email", EMAIL).json()["credential_id"]
    assert _create(env, "email", EMAIL).status_code == 409
    assert _create(env, "email", EMAIL, caller="business-profile").status_code == 403
    assert _remove(env, identity_id, email_id).status_code == 200

    with env["db"].transaction() as c:
        subject = pseudonym(c, identity_id)
    records = _audits(env, "identity.identifier.")
    assert [(r["action"], r["details"]) for r in records] == [
        ("identity.identifier.added", {"type": "email"}),
        ("identity.identifier.removed", {"type": "email"})]
    for record in records:
        assert record["subject_pseudonym"] == subject
        assert record["resource_id"] is None
    assert [r["actor_id"] for r in records] == ["authentication", "authentication"]

    ulid = identity_id.split("_", 1)[1]
    for record in _audits(env, ""):
        assert ulid not in json.dumps([record["details"], record["resource_id"]])
    everything = json.dumps([r.data for r in _rows(env, "select data from event_outbox")]) + caplog.text
    assert not [s for s in SECRETS if s in everything]
