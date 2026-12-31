"""Applications and agents: registered by their owners, looked up by the authentication service."""
import base64
import json
import logging
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from sqlalchemy import text

from aalai_common.errors import ValidationFailed
from aalai_common.ids import is_valid_id, new_id
from aalai_identity.did import did_key_from_jwk
from aalai_identity.repo import pseudonym

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
NAME = "Zq9 Ledger App"
DESCRIPTION = "Zq9 files the books"
REDIRECT = "https://app.example/cb"
PLATFORM_DID = "did:web:id.aalai.test"
PROOF_TYP = "aalai-key-proof+jwt"
KEYS = {}  # public x -> its private key, so that the helpers can prove possession


def _jwk() -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(key.public_key()))
    KEYS[jwk["x"]] = key
    return jwk


def _proof(jwk: dict, owner: str, purpose: str, *, key=None, alg="ES256", typ=PROOF_TYP, **claims) -> str:
    payload = {"aud": PLATFORM_DID, "sub": owner, "purpose": purpose, "iat": int(time.time()), **claims}
    return jwt.encode({k: v for k, v in payload.items() if v is not None}, key or KEYS[jwk["x"]],
                      algorithm=alg, headers={"typ": typ})


def _with_proof(body: dict, field: str, owner: str, purpose: str) -> dict:
    jwk = body.get(field)
    if "key_proof" not in body and isinstance(jwk, dict) and jwk.get("x") in KEYS:
        body["key_proof"] = _proof(jwk, owner, purpose)
    return body


def _public(jwk: dict) -> dict:
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def _private_jwk() -> dict:
    return json.loads(ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP256R1())))


def _p384_jwk() -> dict:
    return json.loads(ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP384R1()).public_key()))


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


def _post(env, owner: str, path: str, body: dict):
    # json.dumps escapes a lone surrogate; the client's own encoder cannot send one.
    return env["client"].post(path, content=json.dumps(body),
                              headers={**env["user_auth"](owner), "Content-Type": "application/json"})


def _app(env, owner: str, **over):
    body = {"name": NAME, "client_type": "public", "redirect_uris": [REDIRECT], **over}
    return _post(env, owner, "/v1/applications", _with_proof(body, "jwk", owner, "application"))


def _agent(env, owner: str, **over):
    body = {"name": NAME, "description": DESCRIPTION, "signing_jwk": _jwk(), "encryption_jwk": _jwk(), **over}
    return _post(env, owner, "/v1/agents", _with_proof(body, "signing_jwk", owner, "agent"))


def _get(env, owner: str, path: str):
    return env["client"].get(path, headers=env["user_auth"](owner))


def _client(env, client_id: str, caller: str = "authentication"):
    return env["client"].get(f"/internal/v1/clients/{client_id}", headers=env["service_auth"](caller))


def _assert_nothing_registered(env):
    assert _rows(env, "select 1 from identities where kind in ('application', 'agent')") == []
    assert _events(env, "identity.created") == []


def _b58decode(value: str) -> bytes:
    n = 0
    for c in value:
        n = n * 58 + BASE58.index(c)
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def test_did_key_roundtrip_and_prefix():
    parities = set()
    for _ in range(32):
        jwk = _jwk()
        did = did_key_from_jwk(jwk)
        assert did.startswith("did:key:zDn"), did
        raw = _b58decode(did.removeprefix("did:key:z"))
        assert raw[:2] == b"\x80\x24" and len(raw) == 35
        parities.add(raw[2])
        point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw[2:]).public_numbers()
        x, y = (base64.urlsafe_b64decode(jwk[k] + "=") for k in ("x", "y"))
        assert (point.x, point.y) == (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
    assert parities == {2, 3}


def test_did_key_refuses_private_and_other_curves():
    for bad in (_private_jwk(), _p384_jwk(), {}, None):
        with pytest.raises(ValidationFailed) as e:
            did_key_from_jwk(bad)
        assert e.value.code == "invalid_key"


def test_register_public_app_redirect_uri_rules(env):
    owner = env["create"]()["id"]
    env_events = len(_events(env, "identity.created"))
    bad = ["http://evil.example/cb", "https://a.example/cb#x", "/relative", "https://a.example/cb#",
           "https://user@a.example/cb", "https://@a.example/cb", "https://user:pw@a.example/",
           "http://localhost@evil.example/cb", "http://localhost.evil.example/cb",
           "http://127.0.0.1.evil.example/cb", "http://[::1]/cb", "ftp://a.example/cb", "com.example.app:/cb",
           "https:///cb", "https:a.example", "https://", "https://:443/cb", "https://a.example:99999/cb",
           "https://a.example:x/cb", "https://[a/cb", "https://*.example/cb", "https://a.example\\@evil/cb",
           "https://a.example/c b", "https://a.exa\nmple/cb", " https://a.example/cb", "https://é.example/cb",
           "https://a.example/\ud800", "https://a.example/\x00", "https://a.example/" + "x" * 1983, ""]
    for uri in bad:
        resp = _app(env, owner, redirect_uris=[REDIRECT, uri])
        assert resp.status_code == 422, (uri, resp.text)
        assert resp.json()["error"]["code"] == "invalid_redirect_uri", (uri, resp.text)
    for uris in ([], [f"{REDIRECT}/{n}" for n in range(11)]):
        resp = _app(env, owner, redirect_uris=uris)
        assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_redirect_uri", resp.text
    for over in ({"name": ""}, {"name": "x" * 101}, {"name": "a\ud800"}, {"name": "a\x00"},
                 {"client_type": "secret"}):
        assert _app(env, owner, **over).status_code == 422, over
    assert _rows(env, "select 1 from applications") == []
    assert len(_events(env, "identity.created")) == env_events

    good = ["http://localhost/cb", "http://localhost:3000/cb?a=1", "http://127.0.0.1:8080/cb",
            "https://a.example:8443/cb", "https://a.example/" + "x" * 1982]
    resp = _app(env, owner, name="x" * 100, redirect_uris=good)
    assert resp.status_code == 201, resp.text
    assert _app(env, owner, redirect_uris=[f"{REDIRECT}/{n}" for n in range(10)]).status_code == 201
    assert _client(env, resp.json()["client_id"]).json()["redirect_uris"] == good


def test_register_public_app_without_jwk_gets_did_web(env, caplog):
    caplog.set_level(logging.DEBUG)
    owner = env["create"]()["id"]
    resp = _app(env, owner)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert set(body) == {"client_id", "did", "trust_level"} and body["trust_level"] == "unverified"
    app_id = body["client_id"]
    assert is_valid_id(app_id, "app")
    assert body["did"] == f"did:web:id.aalai.test:id:{app_id.removeprefix('app_')}"
    assert _events(env, "identity.created") == [{"identity_id": app_id, "kind": "application"}]
    [audit] = _audits(env, "identity.application.")
    assert (audit["action"], audit["actor_id"]) == ("identity.application.registered", owner)
    assert (audit["resource_type"], audit["resource_id"]) == ("application", app_id)
    assert audit["subject_pseudonym"] == _subject(env, owner) and audit["details"] == {}
    everything = json.dumps([r.data for r in _rows(env, "select data from event_outbox")]) + caplog.text
    assert NAME not in everything and REDIRECT not in everything
    assert _client(env, app_id).json() == {
        "client_id": app_id, "kind": "application", "client_type": "public", "redirect_uris": [REDIRECT],
        "jwks": [], "trust_level": "unverified", "status": "active", "name": NAME}


def test_register_confidential_app_requires_jwk(env):
    owner = env["create"]()["id"]
    for over in ({}, {"jwk": None}):
        resp = _app(env, owner, client_type="confidential", **over)
        assert resp.status_code == 422 and resp.json()["error"]["code"] == "jwk_required", resp.text
    for bad in ({}, "key", _private_jwk(), _p384_jwk()):
        for client_type in ("public", "confidential"):
            resp = _app(env, owner, client_type=client_type, jwk=bad)
            assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_key", resp.text
    _assert_nothing_registered(env)

    jwk = _jwk()
    resp = _app(env, owner, client_type="confidential", jwk={**jwk, "kid": "mine"})
    assert resp.status_code == 201, resp.text
    assert resp.json()["did"] == did_key_from_jwk(jwk)
    found = _client(env, resp.json()["client_id"]).json()
    assert found["client_type"] == "confidential" and found["jwks"] == [_public(jwk)]


def test_a_key_identifies_only_one_identity(env):
    owner, other, jwk = env["create"]()["id"], env["create"]()["id"], _jwk()
    assert _agent(env, owner, signing_jwk=jwk).status_code == 201
    for resp in (_agent(env, other, signing_jwk=jwk), _app(env, owner, jwk=jwk)):
        assert resp.status_code == 409 and resp.json()["error"]["code"] == "key_in_use", resp.text
    assert len(_rows(env, "select 1 from identities where kind in ('application', 'agent')")) == 1
    assert len(_audits(env, "identity.agent.")) == 1 and _audits(env, "identity.application.") == []


def test_agent_gets_did_key_and_zero_permissions(env, caplog):
    caplog.set_level(logging.DEBUG)
    owner, signing, encryption = env["create"]()["id"], _jwk(), _jwk()
    resp = _agent(env, owner, signing_jwk=signing, encryption_jwk=encryption)
    assert resp.status_code == 201, resp.text
    agent_id = resp.json()["agent_id"]
    assert is_valid_id(agent_id, "agt")
    assert resp.json() == {"agent_id": agent_id, "did": did_key_from_jwk(signing), "permissions": []}
    [row] = _rows(env, "select kind, encryption_jwk from identities where id = :id", id=agent_id)
    assert (row.kind, row.encryption_jwk) == ("agent", _public(encryption))
    [agent] = _rows(env, "select * from agents")
    assert (agent.owner_id, agent.name, agent.description) == (owner, NAME, DESCRIPTION)
    assert agent.signing_jwk == _public(signing)
    assert _events(env, "identity.created") == [{"identity_id": agent_id, "kind": "agent"}]
    [audit] = _audits(env, "identity.agent.")
    assert (audit["action"], audit["actor_id"]) == ("identity.agent.registered", owner)
    assert (audit["resource_type"], audit["resource_id"]) == ("agent", agent_id)
    assert audit["subject_pseudonym"] == _subject(env, owner) and audit["details"] == {}
    everything = json.dumps([r.data for r in _rows(env, "select data from event_outbox")]) + caplog.text
    assert "Zq9" not in everything
    assert _client(env, agent_id).json() == {
        "client_id": agent_id, "kind": "agent", "client_type": "confidential", "redirect_uris": [],
        "jwks": [_public(signing)], "trust_level": "unverified", "status": "active", "name": NAME}


def test_agent_validates_keys_and_lengths(env):
    owner = env["create"]()["id"]
    for field in ("signing_jwk", "encryption_jwk"):
        for bad in (None, {}, _private_jwk(), _p384_jwk()):
            resp = _agent(env, owner, **{field: bad})
            assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_key", resp.text
    for over in ({"name": ""}, {"name": "x" * 101}, {"description": "x" * 501}, {"description": "a\ud800"},
                 {"description": "a\x00"}):
        assert _agent(env, owner, **over).status_code == 422, over
    _assert_nothing_registered(env)
    assert _agent(env, owner, name="x" * 100, description="x" * 500).status_code == 201


def test_owner_lists_own_applications(env):
    owner = env["create"]()["id"]
    assert _get(env, owner, "/v1/applications").json() == []
    first = _app(env, owner).json()
    second = _app(env, owner, name="second").json()
    listed = _get(env, owner, "/v1/applications").json()
    assert [a["client_id"] for a in listed] == [first["client_id"], second["client_id"]]
    assert set(listed[0]) == {"client_id", "did", "name", "client_type", "redirect_uris", "jwks",
                              "trust_level", "status", "created_at"}
    assert (listed[0]["did"], listed[0]["redirect_uris"], listed[0]["jwks"]) == (first["did"], [REDIRECT], [])
    assert _get(env, owner, f"/v1/applications/{first['client_id']}").json() == listed[0]


def test_cannot_read_another_owners_application(env):
    owner, other = env["create"]()["id"], env["create"]()["id"]
    app_id = _app(env, owner).json()["client_id"]
    assert _get(env, other, "/v1/applications").json() == []
    for path in (app_id, new_id("app"), "a%00"):
        resp = _get(env, other, f"/v1/applications/{path}")
        assert resp.status_code in (404, 422), resp.text
        assert NAME not in resp.text
    assert _get(env, other, f"/v1/applications/{app_id}").status_code == 404


def test_registration_needs_a_signed_in_known_owner(env):
    for path in ("/v1/applications", "/v1/agents"):
        assert env["client"].post(path, json={}).status_code == 401
        assert env["client"].post(path, json={}, headers=env["service_auth"]("authentication")).status_code == 401
    assert env["client"].get("/v1/applications").status_code == 401
    assert env["client"].get(f"/v1/applications/{new_id('app')}").status_code == 401
    assert _app(env, new_id("usr")).status_code == 404
    assert _agent(env, new_id("usr")).status_code == 404
    _assert_nothing_registered(env)


def test_internal_client_lookup_only_for_authentication(env):
    owner = env["create"]()["id"]
    app_id = _app(env, owner).json()["client_id"]
    assert _client(env, app_id).status_code == 200
    for caller in ("probe", "business-profile", "authorization"):
        assert _client(env, app_id, caller).status_code == 403
    path = f"/internal/v1/clients/{app_id}"
    assert env["client"].get(path).status_code == 401
    assert env["client"].get(path, headers=env["user_auth"](owner)).status_code == 401
    for unknown in (new_id("app"), new_id("agt"), owner, "nonsense"):
        assert _client(env, unknown).status_code == 404
    with env["db"].transaction() as c:
        c.execute(text("update identities set status = 'suspended' where id = :id"), {"id": app_id})
    assert _client(env, app_id).json()["status"] == "suspended"


def test_clients_cannot_be_created_as_plain_identities(env):
    for kind in ("application", "agent"):
        resp = env["client"].post("/internal/v1/identities", json={"kind": kind},
                                  headers=env["service_auth"]("authentication"))
        assert resp.status_code == 422
    _assert_nothing_registered(env)


def test_only_a_direct_user_may_register_or_read_clients(env):
    owner = env["create"]()["id"]
    app_id = _app(env, owner).json()["client_id"]
    agent_id = _agent(env, owner).json()["agent_id"]
    tables = "select (select count(*) from identities), (select count(*) from applications)," \
             " (select count(*) from agents), (select count(*) from event_outbox where type = 'identity.created')"
    before = _rows(env, tables)
    app_jwk, signing = _jwk(), _jwk()
    token = env["issuer"].token
    refused = {
        "agent": token(agent_id, kind="agent"),
        "application": token(app_id, kind="application"),
        "agent with a user's sub": token(owner, kind="agent"),
        "delegated": token(owner, act={"sub": agent_id}),
    }
    for who, bearer in refused.items():
        headers = {"Authorization": f"Bearer {bearer}"}
        responses = [
            env["client"].post("/v1/applications", headers=headers, json={
                "name": NAME, "client_type": "public", "redirect_uris": [REDIRECT], "jwk": app_jwk,
                "key_proof": _proof(app_jwk, owner, "application")}),
            env["client"].post("/v1/agents", headers=headers, json={
                "name": NAME, "description": DESCRIPTION, "signing_jwk": signing, "encryption_jwk": _jwk(),
                "key_proof": _proof(signing, owner, "agent")}),
            env["client"].get("/v1/applications", headers=headers),
            env["client"].get(f"/v1/applications/{app_id}", headers=headers),
            env["client"].get("/v1/agents", headers=headers),
            env["client"].get(f"/v1/agents/{agent_id}", headers=headers),
        ]
        for resp in responses:
            assert resp.status_code == 403, (who, resp.request.method, resp.url.path, resp.text)
            assert resp.json()["error"]["code"] == "user_required", (who, resp.text)
    assert _rows(env, tables) == before


def test_application_bound_token_cannot_register_clients(env):
    """A person's token issued to an application is the application's, never the person: it may not
    register applications or agents in their name, nor read theirs."""
    owner = env["create"]()["id"]
    app_id = _app(env, owner).json()["client_id"]
    agent_id = _agent(env, owner).json()["agent_id"]
    before = _rows(env, "select (select count(*) from identities), (select count(*) from event_outbox"
                        " where type = 'identity.created')")
    bound = {"Authorization": "Bearer " + env["issuer"].token(owner, client_id=app_id, azp=app_id, amr=["otp"])}
    app_jwk, signing = _jwk(), _jwk()
    responses = [
        env["client"].post("/v1/applications", headers=bound, json={
            "name": NAME, "client_type": "public", "redirect_uris": [REDIRECT], "jwk": app_jwk,
            "key_proof": _proof(app_jwk, owner, "application")}),
        env["client"].post("/v1/agents", headers=bound, json={
            "name": NAME, "description": DESCRIPTION, "signing_jwk": signing, "encryption_jwk": _jwk(),
            "key_proof": _proof(signing, owner, "agent")}),
        env["client"].get("/v1/applications", headers=bound),
        env["client"].get(f"/v1/applications/{app_id}", headers=bound),
        env["client"].get("/v1/agents", headers=bound),
        env["client"].get(f"/v1/agents/{agent_id}", headers=bound),
    ]
    for resp in responses:
        assert resp.status_code == 403, (resp.request.method, resp.url.path, resp.text)
        assert resp.json()["error"]["code"] == "user_required"
    assert _rows(env, "select (select count(*) from identities), (select count(*) from event_outbox"
                      " where type = 'identity.created')") == before
    assert _get(env, owner, "/v1/applications").status_code == 200  # the person's own token may


def _assert_proof_refused(env, resp, why):
    assert resp.status_code == 422, (why, resp.text)
    assert resp.json()["error"]["code"] == "invalid_key_proof", (why, resp.text)
    _assert_nothing_registered(env)


@pytest.mark.parametrize("purpose", ["application", "agent"])
def test_registration_needs_a_proof_of_the_did_key(env, purpose):
    owner, other, jwk = env["create"]()["id"], env["create"]()["id"], _jwk()
    env["clock"].now = now = int(time.time())

    def register(proof):
        if purpose == "application":
            return _app(env, owner, jwk=jwk, key_proof=proof)
        return _agent(env, owner, signing_jwk=jwk, key_proof=proof)

    def proof(**over):
        return _proof(jwk, over.pop("sub", owner), over.pop("purpose", purpose), **{"iat": now, **over})

    good = proof()
    header, payload, signature = good.split(".")
    other_key = ec.generate_private_key(ec.SECP256R1())
    refused = {
        "missing": None, "empty": "", "not a string": {"jwt": good}, "not a jws": "nonsense",
        "surrogate": "\ud800", "two parts": f"{header}.{payload}", "too long": proof(pad="x" * 9000),
        "tampered": f"{header}.{payload}.{signature[::-1]}",
        "alg none": jwt.encode({"aud": PLATFORM_DID}, None, algorithm="none", headers={"typ": PROOF_TYP}),
        "alg HS256": jwt.encode({"aud": PLATFORM_DID}, "k" * 32, algorithm="HS256", headers={"typ": PROOF_TYP}),
        "wrong typ": proof(typ="JWT"), "another key": proof(key=other_key),
        "another key, named in the header": jwt.encode(
            {"aud": PLATFORM_DID, "sub": owner, "purpose": purpose, "iat": now}, other_key, algorithm="ES256",
            headers={"typ": PROOF_TYP, "jwk": json.loads(ECAlgorithm.to_jwk(other_key.public_key()))}),
        "wrong aud": proof(aud="did:web:evil.example"), "aud list": proof(aud=[PLATFORM_DID]),
        "no aud": proof(aud=None), "another user": proof(sub=other), "no sub": _proof(jwk, None, purpose, iat=now),
        "wrong purpose": proof(purpose="agent" if purpose == "application" else "application"),
        "no purpose": _proof(jwk, owner, None, iat=now), "no iat": proof(iat=None), "old": proof(iat=now - 301),
        "future": proof(iat=now + 61), "iat text": proof(iat=str(now)), "iat float": proof(iat=now + 0.5),
    }
    for why, bad in refused.items():
        _assert_proof_refused(env, register(bad), why)
    assert register(proof(iat=now - 300)).status_code == 201


def test_a_valid_proof_registers_and_is_never_recorded(env, caplog):
    caplog.set_level(logging.DEBUG)
    owner, jwk = env["create"]()["id"], _jwk()
    env["clock"].now = now = int(time.time()) + 3600  # the window follows the service clock
    _assert_proof_refused(env, _app(env, owner, jwk=jwk), "stale by the service clock")
    proof = _proof(jwk, owner, "application", iat=now + 60)
    assert _app(env, owner, jwk=jwk, key_proof=proof).status_code == 201
    everything = json.dumps([r.data for r in _rows(env, "select data from event_outbox")]) + caplog.text
    assert all(part not in everything for part in proof.split("."))


def test_an_application_proof_cannot_register_an_agent(env):
    owner, jwk = env["create"]()["id"], _jwk()
    resp = _agent(env, owner, signing_jwk=jwk, key_proof=_proof(jwk, owner, "application"))
    _assert_proof_refused(env, resp, "replayed")


def test_owner_reads_own_agents(env):
    owner, other, signing = env["create"]()["id"], env["create"]()["id"], _jwk()
    assert _get(env, owner, "/v1/agents").json() == []
    first = _agent(env, owner, signing_jwk=signing).json()
    second = _agent(env, owner, name="second").json()
    listed = _get(env, owner, "/v1/agents").json()
    assert [a["agent_id"] for a in listed] == [first["agent_id"], second["agent_id"]]
    assert set(listed[0]) == {"agent_id", "did", "name", "description", "signing_jwk", "permissions",
                              "status", "created_at"}
    assert {k: listed[0][k] for k in ("did", "name", "description", "signing_jwk", "permissions", "status")} == {
        "did": first["did"], "name": NAME, "description": DESCRIPTION, "signing_jwk": _public(signing),
        "permissions": [], "status": "active"}
    assert _get(env, owner, f"/v1/agents/{first['agent_id']}").json() == listed[0]

    assert _get(env, other, "/v1/agents").json() == []
    for agent_id in (first["agent_id"], new_id("agt")):
        resp = _get(env, other, f"/v1/agents/{agent_id}")
        assert resp.status_code == 404 and NAME not in resp.text, resp.text
    assert env["client"].get("/v1/agents").status_code == 401
    assert env["client"].get(f"/v1/agents/{first['agent_id']}").status_code == 401
