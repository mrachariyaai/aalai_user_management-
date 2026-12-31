import base64
import hashlib
import hmac
import json
import stat
import threading

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from sqlalchemy import text

from aalai_common.access import unclassified_routes
from aalai_common.ids import is_valid_id, new_id
from aalai_identity.did import PlatformDid
from aalai_identity.repo import pseudonym

DOMAIN = "id.aalai.test"


def _jwk(curve=ec.SECP256R1, private=False) -> dict:
    key = ec.generate_private_key(curve())
    return json.loads(ECAlgorithm.to_jwk(key if private else key.public_key()))


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).all()


def _outbox(env, type: str) -> list[dict]:
    return [r.data for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _pseudonym(env, identity_id):
    with env["db"].transaction() as c:
        return pseudonym(c, identity_id)


def _ulid(identity_id: str) -> str:
    return identity_id.split("_", 1)[1]


@pytest.mark.parametrize("kind,prefix", [("user", "usr"), ("business", "biz")])
def test_create_identity_has_prefixed_id_and_did_web(env, kind, prefix):
    body = env["create"](kind)
    assert set(body) == {"id", "did", "kind"}
    assert is_valid_id(body["id"], prefix)
    assert body["did"] == f"did:web:{DOMAIN}:id:{_ulid(body['id'])}"
    assert body["kind"] == kind


def test_create_user_identity_has_did_web_and_emits_user_registered(env):
    body = env["create"]("user")
    assert body["did"] == f"did:web:{DOMAIN}:id:{_ulid(body['id'])}"
    assert _outbox(env, "user.registered") == [{"identity_id": body["id"]}]
    assert _outbox(env, "identity.created") == []


def test_create_business_identity_emits_identity_created(env):
    body = env["create"]("business")
    assert _outbox(env, "identity.created") == [{"identity_id": body["id"], "kind": "business"}]
    assert _outbox(env, "user.registered") == []


@pytest.mark.parametrize("kind", ["agent", "application", "robot", ""])
def test_internal_create_rejects_other_kinds(env, kind):
    resp = env["client"].post("/internal/v1/identities", json={"kind": kind},
                              headers=env["service_auth"]("authentication"))
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_kind"
    assert _rows(env, "select 1 from identities") == []


def test_internal_create_only_from_allowed_services(env):
    c = env["client"]
    denied = c.post("/internal/v1/identities", json={"kind": "user"}, headers=env["service_auth"]("probe"))
    assert denied.status_code == 403
    assert c.post("/internal/v1/identities", json={"kind": "user"}).status_code == 401
    assert _rows(env, "select 1 from identities") == []
    ok = c.post("/internal/v1/identities", json={"kind": "business"},
                headers=env["service_auth"]("business-profile"))
    assert ok.status_code == 201


def test_internal_get_identity(env):
    body = env["create"]("user")
    c, auth = env["client"], env["service_auth"]("probe")
    got = c.get(f"/internal/v1/identities/{body['id']}", headers=auth)
    assert got.status_code == 200
    assert got.json() == {"id": body["id"], "kind": "user", "did": body["did"], "status": "active", "verified": []}
    assert c.get(f"/internal/v1/identities/{new_id('usr')}", headers=auth).status_code == 404
    assert c.get(f"/internal/v1/identities/{body['id']}").status_code == 401


def test_user_profile_may_create_a_user_identity_without_an_identifier(env):
    """A guardian's minor: a person with an AALAI ID and no identifier, so with no way to sign in."""
    c, auth = env["client"], env["service_auth"]("user-profile")
    resp = c.post("/internal/v1/identities", json={"kind": "user"}, headers=auth)
    assert resp.status_code == 201, resp.text
    minor = resp.json()
    assert is_valid_id(minor["id"], "usr") and minor["kind"] == "user"
    assert _outbox(env, "user.registered") == [{"identity_id": minor["id"]}]
    assert _rows(env, "select 1 from identity_credentials") == []
    [record] = _outbox(env, "audit.recorded")
    assert (record["action"], record["actor_id"]) == ("identity.created", "user-profile")
    refused = c.post("/internal/v1/identities", headers=auth,
                     json={"kind": "user", "identifier": {"type": "mobile", "value": "+91 98765 43210"}})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "service_not_allowed", refused.text
    assert "98765" not in refused.text
    assert [r.id for r in _rows(env, "select id from identities")] == [minor["id"]]
    assert _rows(env, "select 1 from identity_credentials") == []


@pytest.mark.parametrize("kind", ["business", "agent"])
def test_user_profile_may_create_only_user_identities(env, kind):
    """Least privilege: a minor is a person, so user-profile may mint people and nothing else."""
    refused = env["client"].post("/internal/v1/identities", json={"kind": kind},
                                 headers=env["service_auth"]("user-profile"))
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "service_not_allowed", refused.text
    assert kind not in refused.json()["error"]["message"]
    assert _rows(env, "select 1 from identities") == []
    # Nothing but the platform's record of the refused request: no event and no domain audit.
    assert [r.type for r in _rows(env, "select type from event_outbox")] == ["audit.recorded"]
    [record] = _outbox(env, "audit.recorded")
    assert (record["action"], record["result"], record["reason"]) == (
        "http.POST /internal/v1/identities", "denied", "service_not_allowed")


def test_internal_get_lists_verified_contact_types_without_values(env):
    c, svc = env["client"], env["service_auth"]("authentication")

    def person(*identifiers):
        first, *more = identifiers
        made = c.post("/internal/v1/identities", json={"kind": "user", "identifier": first}, headers=svc)
        assert made.status_code == 201, made.text
        for identifier in more:
            added = c.post(f"/internal/v1/identities/{made.json()['id']}/identifiers", json=identifier, headers=svc)
            assert added.status_code == 201, added.text
        return made.json()

    mobile, email = {"type": "mobile", "value": "+91 98765 43210"}, {"type": "email", "value": "guardian@example.test"}
    both = person(mobile, email)  # the mobile first: the answer still lists email, then mobile
    email_only = person({"type": "email", "value": "parent@example.test"})
    mobile_only = person({"type": "mobile", "value": "+91 91234 56789"})
    bare = env["create"]("user")

    def get(identity_id):
        got = c.get(f"/internal/v1/identities/{identity_id}", headers=env["service_auth"]("user-profile"))
        assert got.status_code == 200, got.text
        return got

    answer = get(both["id"])
    assert answer.json() == {"id": both["id"], "kind": "user", "did": both["did"], "status": "active",
                             "verified": ["email", "mobile"]}
    for value in ("98765", "43210", "guardian", "example.test", "@"):
        assert value not in answer.text
    assert get(email_only["id"]).json()["verified"] == ["email"]
    assert get(mobile_only["id"]).json()["verified"] == ["mobile"]
    assert get(bare["id"]).json()["verified"] == []


def test_platform_did_document_and_identity_did_document(env):
    c = env["client"]
    platform = f"did:web:{DOMAIN}"
    doc = c.get("/.well-known/did.json", headers={"Host": "evil.example"}).json()
    assert doc["id"] == platform
    assert doc["@context"][0] == "https://www.w3.org/ns/did/v1"
    assert doc["assertionMethod"] == [f"{platform}#vc-1"]
    [method] = doc["verificationMethod"]
    assert method["id"] == f"{platform}#vc-1" and method["controller"] == platform
    jwk = method["publicKeyJwk"]
    assert jwk["kty"] == "EC" and jwk["crv"] == "P-256" and "d" not in jwk

    signed = env["app"].state.platform_did.sign({"sub": "x"}, "JWT")
    assert jwt.get_unverified_header(signed) == {"alg": "ES256", "typ": "JWT", "kid": f"{platform}#vc-1"}
    assert jwt.decode(signed, ECAlgorithm.from_jwk(json.dumps(jwk)), algorithms=["ES256"]) == {"sub": "x"}

    body = env["create"]("user")
    got = c.get(f"/id/{_ulid(body['id'])}/did.json", headers={"Host": "evil.example"})
    assert got.status_code == 200
    assert got.json() == {"@context": ["https://www.w3.org/ns/did/v1"], "id": body["did"], "keyAgreement": []}


def test_did_document_unknown_404_and_deleted_410(env):
    c = env["client"]
    assert c.get(f"/id/{_ulid(new_id('usr'))}/did.json").status_code == 404
    body = env["create"]("user")
    url = f"/id/{_ulid(body['id'])}/did.json"
    with env["db"].transaction() as conn:
        conn.execute(text("update identities set status = 'deleted' where id = :id"), {"id": body["id"]})
    gone = c.get(url)
    assert gone.status_code == 410
    assert gone.json()["error"]["code"] == "identity_deleted"


def test_pseudonym_is_hmac_of_secret_stable_and_per_identity(env):
    a, b = env["create"]()["id"], env["create"]()["id"]
    [row] = _rows(env, "select secret from pseudonym_secrets where identity_id = :id", id=a)
    secret = bytes(row.secret)
    assert len(secret) == 32
    expected = hmac.new(secret, a.encode(), hashlib.sha256).hexdigest()
    assert _pseudonym(env, a) == expected == _pseudonym(env, a)
    assert _pseudonym(env, b) not in (None, expected)
    unknown = new_id("usr")
    assert _pseudonym(env, unknown) is None

    c, auth = env["client"], env["service_auth"]("probe")
    resp = c.post("/internal/v1/pseudonyms:compute", json={"identity_ids": [a, b, unknown]}, headers=auth)
    assert resp.status_code == 200
    assert resp.json() == {"pseudonyms": {a: expected, b: _pseudonym(env, b), unknown: None}}
    assert c.post("/internal/v1/pseudonyms:compute", json={"identity_ids": [a]}).status_code == 401
    assert c.post("/internal/v1/pseudonyms:compute", json={"identity_ids": [a] * 100},
                  headers=auth).status_code == 200
    assert c.post("/internal/v1/pseudonyms:compute", json={"identity_ids": [a] * 101},
                  headers=auth).status_code == 422


def test_identity_audit_records_use_pseudonym_not_id(env):
    body = env["create"]("user")
    [record] = _outbox(env, "audit.recorded")
    assert record["action"] == "identity.created"
    assert record["subject_pseudonym"] == _pseudonym(env, body["id"])
    assert record["resource_id"] is None
    assert record["actor_id"] == "authentication"
    assert _ulid(body["id"]) not in json.dumps(record)
    [envelope] = _rows(env, "select subject from event_outbox where type = 'audit.recorded'")
    assert envelope.subject is None


def test_me_requires_token_and_returns_own_identity(env):
    c = env["client"]
    mine, _other = env["create"](), env["create"]()
    assert c.get("/v1/identity/me").status_code == 401
    resp = c.get("/v1/identity/me", headers=env["user_auth"](mine["id"]))
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) == {"id", "kind", "did", "status", "created_at", "identifiers"}
    assert body["identifiers"] == []
    assert (body["id"], body["kind"], body["did"], body["status"]) == (mine["id"], "user", mine["did"], "active")
    assert c.get("/v1/identity/me", headers=env["user_auth"](new_id("usr"))).status_code == 404


def test_encryption_key_set_and_published(env):
    c = env["client"]
    body = env["create"]()
    auth = env["user_auth"](body["id"])
    jwk = _jwk()
    sent = {**jwk, "ext": True, "key_ops": []}
    assert c.put("/v1/identity/me/encryption-key", json={"jwk": sent}).status_code == 401
    resp = c.put("/v1/identity/me/encryption-key", json={"jwk": sent}, headers=auth)
    assert resp.status_code == 200, resp.text
    public = {k: jwk[k] for k in ("kty", "crv", "x", "y")}
    assert resp.json() == {"jwk": public}

    doc = c.get(f"/id/{_ulid(body['id'])}/did.json").json()
    assert doc["keyAgreement"] == [{"id": f"{body['did']}#enc-1", "type": "JsonWebKey2020",
                                    "controller": body["did"], "publicKeyJwk": public}]

    [record] = [r for r in _outbox(env, "audit.recorded") if r["action"] == "identity.encryption_key.set"]
    assert record["subject_pseudonym"] == _pseudonym(env, body["id"])
    assert record["actor_id"] == body["id"]
    assert record["resource_id"] is None and record["details"] == {}


def _short_coordinate() -> dict:
    jwk = _jwk()
    return {**jwk, "x": base64.urlsafe_b64encode(b"\x01" * 31).rstrip(b"=").decode()}


def _off_curve() -> dict:
    jwk = _jwk()
    return {**jwk, "y": _jwk()["y"]}


@pytest.mark.parametrize("make", [
    lambda: _jwk(private=True),
    lambda: _jwk(curve=ec.SECP384R1),
    lambda: {**_jwk(), "crv": "secp256k1"},
    lambda: {**_jwk(), "kty": "RSA"},
    lambda: {k: v for k, v in _jwk().items() if k != "y"},
    lambda: {**_jwk(), "x": 5},
    lambda: {**_jwk(), "x": "!" * 43},
    _short_coordinate,
    _off_curve,
    lambda: "not-an-object",
], ids=["private", "p384", "wrong_crv", "wrong_kty", "no_y", "x_not_text", "x_not_base64",
        "x_short", "off_curve", "not_object"])
def test_encryption_key_rejects_private_or_wrong_curve(env, make):
    body = env["create"]()
    resp = env["client"].put("/v1/identity/me/encryption-key", json={"jwk": make()},
                             headers=env["user_auth"](body["id"]))
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_key"
    [row] = _rows(env, "select encryption_jwk from identities where id = :id", id=body["id"])
    assert row.encryption_jwk is None


def test_platform_did_key_created_once_with_0600(tmp_path):
    path = tmp_path / "identity" / "platform-did.key.pem"
    found, errors = [], []

    def start():
        try:
            found.append(PlatformDid(tmp_path, DOMAIN).document())
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=start) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and len(found) == 8
    assert all(doc == found[0] for doc in found)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in path.parent.iterdir()] == [path.name]
    created = path.read_bytes()
    assert PlatformDid(tmp_path, DOMAIN).document() == found[0]
    assert path.read_bytes() == created


def test_all_routes_classified(env):
    assert unclassified_routes(env["app"]) == []


def test_application_bound_token_cannot_use_identity_me_routes(env):
    """A person's token held by an application is not the person: none of their own-account routes
    takes it, even from an MFA sign-in, and nothing of theirs changes."""
    c, svc = env["client"], env["service_auth"]("authentication")
    person = env["create"]()
    pid, own = person["id"], env["user_auth"](person["id"])
    for value in ("a@example.com", "b@example.com"):
        resp = c.post(f"/internal/v1/identities/{pid}/identifiers", json={"type": "email", "value": value},
                      headers=svc)
        assert resp.status_code < 300, resp.text
    device = c.post(f"/internal/v1/identities/{pid}/devices:touch", json={}, headers=svc).json()["device_id"]
    app_id = new_id("app")
    bound = {"Authorization": "Bearer " + env["issuer"].token(pid, client_id=app_id, azp=app_id,
                                                               amr=["otp", "totp", "mfa"])}
    calls = [("GET", "/v1/identity/me", None), ("GET", "/v1/identity/me/devices", None),
             ("DELETE", f"/v1/identity/me/devices/{device}", None),
             ("PUT", "/v1/identity/me/encryption-key", {"jwk": _jwk()}),
             ("GET", "/v1/identity/me/credentials", None), ("GET", "/v1/identity/me/card", None)]
    events = len(_rows(env, "select 1 from event_outbox"))
    for method, path, body in calls:
        resp = c.request(method, path, json=body, headers=bound)
        assert resp.status_code == 403, (method, path, resp.text)
        assert resp.json()["error"]["code"] == "user_required", (method, path)
    assert len(c.get("/v1/identity/me", headers=own).json()["identifiers"]) == 2
    assert [d["id"] for d in c.get("/v1/identity/me/devices", headers=own).json()] == [device]
    assert c.get(f"/id/{_ulid(pid)}/did.json").json()["keyAgreement"] == []
    stored = _rows(env, "select type, data from event_outbox order by seq")[events:]
    assert {r.type for r in stored} == {"audit.recorded"}  # only the request audit's denials
    assert {r.data["reason"] for r in stored} == {"user_required"}
