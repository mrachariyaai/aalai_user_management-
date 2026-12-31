"""Passkeys: registering one, signing in with it, and the passkeys a person holds."""
import json
import logging
import os
import re
import threading
import time
from datetime import datetime

import jwt
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_authentication.main import build_app
from aalai_authentication.settings import AuthSettings
from aalai_common.ids import is_valid_id, new_id
from aalai_common.kv import MemoryKV
from soft_authenticator import SoftAuthenticator, b64url, unb64url

RP_ID, ORIGIN = "localhost", "http://localhost:3100"  # AALAI Access, one of the portal origins
CONSOLE_ORIGIN = "http://localhost:3199"
ELSEWHERE = "http://localhost:3999"  # no AALAI site
CLIENT_IP, CLIENT_UA = "203.0.113.7", "TestPhone/1.0"
PHONE = {"X-Forwarded-For": CLIENT_IP, "User-Agent": CLIENT_UA}
TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}
INVALID = ("passkey_invalid", "The passkey could not be verified", {})
# Once a person holds a passkey, only a multi-factor session changes their factors (test_mfa.py).
MULTI_FACTOR = ("passkey", "mfa")
LOGIN_FIELDS = "identity_id, method, result, reason, device_id, ip, user_agent"


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return [dict(r) for r in c.execute(text(sql), params).mappings().all()]


def _events(env, type: str) -> list[dict]:
    return [r["data"] for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _audits(env, action: str) -> list[tuple]:
    return [(a["actor_id"], a["actor_type"], a["resource_type"], a["resource_id"], a["result"], a["reason"],
             a["details"]) for a in _events(env, "audit.recorded") if a["action"] == action]


def _logins(env) -> list[dict]:
    return _rows(env, f"select {LOGIN_FIELDS} from login_events order by occurred_at, id")


def _code(resp) -> str:
    return resp.json()["error"]["code"]


def _refusal(resp) -> tuple:
    """All a caller learns from a refusal but its request id."""
    error = resp.json()["error"]
    return resp.status_code, error["code"], error["message"], error["details"]


def _claims(access_token: str) -> dict:
    return jwt.decode(access_token, options={"verify_signature": False})


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def _later(env, seconds: float) -> None:
    env["clock"].offset += seconds


def _registration_options(env, auth, client=None) -> dict:
    resp = (client or env["client"]).post("/v1/auth/passkeys/register/options", headers=auth)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _register_credential(env, person, credential, *, client=None, headers=None, **body):
    return (client or env["client"]).post("/v1/auth/passkeys/register/verify", json={"credential": credential, **body},
                                          headers={**person["auth"], **(headers or {})})


def _register(env, person, authenticator, *, client=None, headers=None, name=None, **create):
    credential = authenticator.create(_registration_options(env, person["auth"], client), **create)
    return _register_credential(env, person, credential, client=client, headers=headers,
                                **({"name": name} if name is not None else {}))


def _multi_factor(env, person: dict) -> dict:
    """Another session of ``person``, signed in with a passkey."""
    return env["sign_in"](person["identity_id"], amr=MULTI_FACTOR)


def _passkey(env, person=None) -> tuple[dict, SoftAuthenticator]:
    """A signed-in person with a registered passkey, and the authenticator that holds it."""
    person = person or env["sign_in"]()
    authenticator = SoftAuthenticator(RP_ID, ORIGIN)
    resp = _register(env, person, authenticator)
    assert resp.status_code == 201, resp.text
    return person, authenticator


def _login_options(env, client=None) -> tuple[str, dict]:
    resp = (client or env["client"]).post("/v1/auth/passkeys/login/options")
    assert resp.status_code == 200, resp.text
    return resp.json()["challenge_id"], resp.json()["options"]


def _verify(env, challenge_id, credential, *, client=None, headers=None, **body):
    return (client or env["client"]).post("/v1/auth/passkeys/login/verify", headers=headers or {},
                                          json={"challenge_id": challenge_id, "credential": credential, **body})


def _login(env, authenticator, *, client=None, headers=None, body=None, **get):
    challenge_id, options = _login_options(env, client)
    return _verify(env, challenge_id, authenticator.get(options, **get), client=client, headers=headers,
                   **(body or {}))


def _tampered_signature(assertion: dict) -> dict:
    signature = bytearray(unb64url(assertion["response"]["signature"]))
    signature[-1] ^= 1
    assertion["response"]["signature"] = b64url(bytes(signature))
    return assertion


def _reasons(env) -> list[str]:
    return [r["reason"] for r in _logins(env) if r["result"] == "failure"]


# Registering and signing in


def test_register_and_login_with_passkey_amr_includes_mfa(env):
    s = env["sign_in"]()
    person = s["identity_id"]
    resp = env["client"].post("/v1/auth/passkeys/register/options", headers=s["auth"])
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    options = resp.json()
    assert options["rp"] == {"id": "localhost", "name": "AALAI"}
    # The authenticator is told the AALAI ID as the user handle, and nothing personal at all.
    assert options["user"] == {"id": b64url(person.encode()), "name": "AALAI account", "displayName": "AALAI account"}
    assert options["authenticatorSelection"] == {"residentKey": "required", "requireResidentKey": True,
                                                 "userVerification": "required"}
    assert (options["attestation"], options["excludeCredentials"], options["timeout"]) == ("none", [], 300000)
    assert -7 in {p["alg"] for p in options["pubKeyCredParams"]}  # ES256, which every passkey offers
    assert len(unb64url(options["challenge"])) >= 32
    assert 295 < env["kv"]._d[f"passkey:register:{person}"][1] - time.monotonic() <= 300

    authenticator = SoftAuthenticator(RP_ID, ORIGIN)
    credential = authenticator.create(options)
    resp = _register_credential(env, s, credential, name="Laptop")
    assert resp.status_code == 201, resp.text
    assert set(resp.json()) == {"authenticator_id"}
    authenticator_id = resp.json()["authenticator_id"]
    assert is_valid_id(authenticator_id, "atr")
    [row] = _rows(env, "select id, identity_id, type, name, credential_id, sign_count, transports,"
                       " confirmed_at is not null as confirmed, revoked_at from authenticators")
    assert row == {"id": authenticator_id, "identity_id": person, "type": "passkey", "name": "Laptop",
                   "credential_id": unb64url(credential["rawId"]), "sign_count": 0,
                   "transports": ["internal", "hybrid"], "confirmed": True, "revoked_at": None}
    again = _registration_options(env, _multi_factor(env, s)["auth"])
    assert again["excludeCredentials"] == [{"id": credential["rawId"], "type": "public-key",
                                            "transports": ["internal", "hybrid"]}]
    assert again["challenge"] != options["challenge"]

    # Nobody is named to sign in: the passkey says whose it is, and is a first factor and MFA in one.
    challenge_id, login = _login_options(env)
    resp = _verify(env, challenge_id, authenticator.get(login), headers=PHONE,
                   device={"name": "Laptop", "platform": "web"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == TOKEN_FIELDS | {"device_token"}
    assert resp.headers["cache-control"] == "no-store"
    claims = _claims(body["access_token"])
    assert (claims["sub"], claims["aalai_kind"], claims["sid"], claims["amr"]) == \
        (person, "user", body["session_id"], ["passkey", "mfa"])
    device_id = env["identity"].devices[body["device_token"]]["device_id"]
    assert _rows(env, "select identity_id, device_id, amr, ip, user_agent from sessions where id = :id",
                 id=body["session_id"]) == [{"identity_id": person, "device_id": device_id,
                                             "amr": ["passkey", "mfa"], "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    [used] = _rows(env, "select sign_count, last_used_at from authenticators")
    assert used["sign_count"] == 1 and used["last_used_at"] is not None

    listed = env["client"].get("/v1/auth/authenticators", headers=_bearer(body["access_token"]))
    assert listed.status_code == 200, listed.text
    [passkey] = listed.json()["passkeys"]
    assert listed.json() == {"passkeys": [passkey], "totp": {"enabled": False, "id": None, "confirmed_at": None},
                             "recovery_codes_left": 0}
    assert (passkey["id"], passkey["name"], passkey["transports"]) == (authenticator_id, "Laptop",
                                                                       ["internal", "hybrid"])
    assert datetime.fromisoformat(passkey["last_used_at"]) == used["last_used_at"]
    assert datetime.fromisoformat(passkey["created_at"]) <= used["last_used_at"]

    assert env["client"].post("/v1/auth/token", json={"refresh_token": body["refresh_token"]}).status_code == 200
    cookie = _login(env, authenticator, body={"refresh_delivery": "cookie",
                                              "device": {"device_token": body["device_token"]}})
    assert set(cookie.json()) == TOKEN_FIELDS - {"refresh_token"}  # a known device gets no new token
    assert cookie.headers["set-cookie"].startswith("aalai_rt=")


def test_login_options_reveal_no_accounts(env):
    c = env["client"]

    def seen(resp) -> tuple:
        """All a caller sees of the options, but for the challenge and ids that differ every time."""
        body = resp.json()
        options = dict(body["options"], challenge=len(body["options"]["challenge"]))
        headers = sorted((k, v) for k, v in resp.headers.items() if k != "x-request-id")
        return resp.status_code, sorted(body), options, is_valid_id(body["challenge_id"], "chl"), headers

    before = c.post("/v1/auth/passkeys/login/options")
    person, _ = _passkey(env)
    _passkey(env, _multi_factor(env, person))
    env["identity"].down = True  # login options never ask identity, so cannot answer differently
    after = c.post("/v1/auth/passkeys/login/options")
    naming = c.post("/v1/auth/passkeys/login/options", json={"identifier": "user@example.com",
                                                             "aalai_id": person["identity_id"]})
    assert seen(before) == seen(after) == seen(naming)
    options = before.json()["options"]
    assert options == {"challenge": options["challenge"], "timeout": 300000, "rpId": "localhost",
                       "allowCredentials": [], "userVerification": "required"}
    assert len({r.json()["challenge_id"] for r in (before, after, naming)}) == 3
    assert len({r.json()["options"]["challenge"] for r in (before, after, naming)}) == 3
    held = [b64url(r["credential_id"]) for r in _rows(env, "select credential_id from authenticators")]
    for resp in (before, after, naming):
        for value in [person["identity_id"], b64url(person["identity_id"].encode()), *held]:
            assert value not in resp.text


def test_wrong_origin_and_wrong_rp_id_rejected(env):
    s = env["sign_in"]()
    forged = {"Origin": ELSEWHERE, "Host": "evil.example", "X-Forwarded-Host": "evil.example"}
    for create in ({"origin": ELSEWHERE}, {"origin": "https://localhost:3100"}, {"rp_id": "evil.example"}):
        resp = _register(env, s, SoftAuthenticator(RP_ID, ORIGIN), **create)
        assert _refusal(resp) == (400, *INVALID), create
        # Only the settings name the RP and its origins: the request's own headers count for nothing.
        resp = _register(env, s, SoftAuthenticator(RP_ID, ORIGIN), headers=forged, **create)
        assert _refusal(resp) == (400, *INVALID), create
    assert _rows(env, "select 1 from authenticators") == []
    assert _register(env, s, SoftAuthenticator(RP_ID, ORIGIN), headers=forged).status_code == 201

    person, authenticator = _passkey(env, _multi_factor(env, s))
    for get in ({"origin": ELSEWHERE}, {"origin": "https://localhost:3100"}, {"rp_id": "evil.example"},
                {"rp_id": "localhost.evil.example"}):
        assert _refusal(_login(env, authenticator, **get)) == (401, *INVALID), get
        assert _refusal(_login(env, authenticator, headers=forged, **get)) == (401, *INVALID), get
    assert _login(env, authenticator, headers=forged).status_code == 200
    for origin in env["settings"].webauthn_origins:  # every portal
        assert _login(env, authenticator, origin=origin).status_code == 200, origin
    assert _reasons(env) == ["origin_mismatch"] * 4 + ["rp_id_mismatch"] * 4


class GatedKV:
    """Holds every reader of a sign-in challenge until all the racers have read it."""

    RECORD = re.compile(r"passkey:login:[^:]+")

    def __init__(self, inner):
        self.inner = inner
        self.barrier: threading.Barrier | None = None

    def get(self, key):
        value = self.inner.get(key)
        if self.barrier is not None and self.RECORD.fullmatch(key):
            self.barrier.wait(10)
        return value

    def __getattr__(self, name):
        return getattr(self.inner, name)


def _race(app, calls) -> list:
    results, lock = [], threading.Lock()

    def run(call):
        resp = call(TestClient(app, raise_server_exceptions=False))
        with lock:
            results.append(resp)

    threads = [threading.Thread(target=run, args=(call,)) for call in calls]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    return results


def test_challenge_is_single_use(env):
    s = env["sign_in"](amr=MULTI_FACTOR)  # minted before the clock moves: the verifier checks iat in real time
    # A passkey without a counter (always 0): only the challenge stops a replayed assertion.
    person, authenticator = _passkey(env, s)
    challenge_id, options = _login_options(env)
    assertion = authenticator.get(options, sign_count=0)
    assert _verify(env, challenge_id, assertion).status_code == 200
    assert _refusal(_verify(env, challenge_id, assertion)) == (401, *INVALID)
    assert env["kv"].get(f"passkey:login:{challenge_id}") is None  # deleted on its first use

    challenge_id, options = _login_options(env)  # a failed first use spends it too
    assert _refusal(_verify(env, challenge_id, _tampered_signature(authenticator.get(options, sign_count=0)))) == \
        (401, *INVALID)
    assert _refusal(_verify(env, challenge_id, authenticator.get(options, sign_count=0))) == (401, *INVALID)

    options = _registration_options(env, s["auth"])
    first, second = SoftAuthenticator(RP_ID, ORIGIN).create(options), SoftAuthenticator(RP_ID, ORIGIN).create(options)
    assert _register_credential(env, s, first).status_code == 201
    assert _refusal(_register_credential(env, s, second)) == (400, *INVALID)
    options = _registration_options(env, s["auth"])
    assert _refusal(_register_credential(env, s, SoftAuthenticator(RP_ID, ELSEWHERE).create(options))) == \
        (400, *INVALID)
    assert _refusal(_register_credential(env, s, SoftAuthenticator(RP_ID, ORIGIN).create(options))) == \
        (400, *INVALID)

    challenge_id, options = _login_options(env)
    stale = _registration_options(env, s["auth"])
    _later(env, 301)
    assert _refusal(_verify(env, challenge_id, authenticator.get(options, sign_count=0))) == (401, *INVALID)
    assert _refusal(_register_credential(env, s, SoftAuthenticator(RP_ID, ORIGIN).create(stale))) == \
        (400, *INVALID)
    assert _reasons(env) == ["challenge_reused", "bad_signature", "challenge_reused", "challenge_expired"]
    assert len(_rows(env, "select 1 from authenticators")) == 2

    # Racing presentations of one challenge: the first to mark it used is the only one verified.
    env["clock"].offset = 0
    kv = GatedKV(MemoryKV())
    app = build_app(env["settings"], kv=kv, clock=env["clock"], identity=env["identity"])
    challenge_id, options = _login_options(env, TestClient(app))
    assertion, racers = authenticator.get(options, sign_count=0), 10
    kv.barrier = threading.Barrier(racers)
    results = _race(app, [lambda c: _verify(env, challenge_id, assertion, client=c)] * racers)
    assert sorted(r.status_code for r in results) == [200] + [401] * (racers - 1), [r.text for r in results]
    assert all(_refusal(r) == (401, *INVALID) for r in results if r.status_code == 401)
    assert _reasons(env).count("challenge_reused") == 2 + racers - 1


def test_unknown_credential_and_bad_signature_same_401(env):
    person, authenticator = _passkey(env)
    other, _ = _passkey(env)
    stranger = SoftAuthenticator(RP_ID, ORIGIN)  # its credential was never registered
    stranger.create({"user": {"id": b64url(new_id("usr").encode())}, "challenge": b64url(os.urandom(32))})

    def foreign_user_handle(options):
        assertion = authenticator.get(options)
        assertion["response"]["userHandle"] = b64url(other["identity_id"].encode())
        return assertion

    cases = {"unknown_credential": stranger.get,
             "bad_signature": lambda options: _tampered_signature(authenticator.get(options)),
             "user_handle_mismatch": foreign_user_handle,
             "malformed": lambda options: {"id": "x", "response": {}}}
    challenge_ids = []
    for reason, make in cases.items():
        challenge_id, options = _login_options(env)
        challenge_ids.append(challenge_id)
        assert _refusal(_verify(env, challenge_id, make(options))) == (401, *INVALID), reason
    _, options = _login_options(env)
    unknown = new_id("chl")
    for challenge_id in (unknown, "not-a-challenge"):
        assert _refusal(_verify(env, challenge_id, authenticator.get(options))) == (401, *INVALID)
    reasons = [*cases, "unknown_challenge", "unknown_challenge"]
    assert _reasons(env) == reasons
    assert {(r["identity_id"], r["method"], r["result"]) for r in _logins(env)} == {(None, "passkey", "failure")}
    # A challenge id is recorded only if it is one: any other text could be personal.
    assert _audits(env, "auth.login.failed") == [
        (None, "anonymous", "challenge", challenge_id, "denied", reason, {"method": "passkey"})
        for challenge_id, reason in zip([*challenge_ids, unknown, None], reasons)]

    challenge_id, options = _login_options(env)  # a userHandle is checked only when the assertion has one
    assertion = authenticator.get(options)
    del assertion["response"]["userHandle"]
    assert _verify(env, challenge_id, assertion).status_code == 200


def test_sign_count_regression_rejected(env):
    person, authenticator = _passkey(env)
    assert _login(env, authenticator, sign_count=5).status_code == 200
    for count in (5, 4, 0):
        assert _refusal(_login(env, authenticator, sign_count=count)) == (401, *INVALID), count
    assert _login(env, authenticator, sign_count=6).status_code == 200
    assert _rows(env, "select sign_count from authenticators") == [{"sign_count": 6}]
    assert _reasons(env) == ["sign_count_regression"] * 3

    _, counterless = _passkey(env)  # an authenticator that keeps no counter always says 0
    for _ in range(2):
        assert _login(env, counterless, sign_count=0).status_code == 200


def test_user_verification_required(env):
    s = env["sign_in"]()
    assert _login_options(env)[1]["userVerification"] == "required"
    resp = _register(env, s, SoftAuthenticator(RP_ID, ORIGIN), user_verified=False)
    assert _refusal(resp) == (400, *INVALID)
    assert _rows(env, "select 1 from authenticators") == []
    person, authenticator = _passkey(env, s)
    assert _refusal(_login(env, authenticator, user_verified=False)) == (401, *INVALID)
    assert _reasons(env) == ["user_not_verified"]
    assert _login(env, authenticator).status_code == 200


def test_delete_passkey_then_login_fails(env):
    person, laptop = _passkey(env, env["sign_in"](amr=MULTI_FACTOR))
    phone = SoftAuthenticator(RP_ID, ORIGIN)
    assert _register(env, person, phone, name="Phone").status_code == 201
    other, others = _passkey(env)
    c = env["client"]
    listed = c.get("/v1/auth/authenticators", headers=person["auth"]).json()["passkeys"]
    assert [p["name"] for p in listed] == ["Passkey", "Phone"]
    laptop_id, phone_id = (p["id"] for p in listed)
    [others_id] = [p["id"] for p in c.get("/v1/auth/authenticators", headers=other["auth"]).json()["passkeys"]]

    assert c.delete(f"/v1/auth/authenticators/{laptop_id}", headers=person["auth"]).status_code == 204
    assert [p["id"] for p in c.get("/v1/auth/authenticators", headers=person["auth"]).json()["passkeys"]] == [phone_id]
    assert [r["revoked_at"] is not None for r in _rows(
        env, "select revoked_at from authenticators where id = :id", id=laptop_id)] == [True]
    assert _refusal(_login(env, laptop)) == (401, *INVALID)
    assert _reasons(env) == ["unknown_credential"]
    assert _login(env, phone).status_code == 200
    options = _registration_options(env, person["auth"])
    assert [unb64url(e["id"]) for e in options["excludeCredentials"]] == list(phone.credentials)

    for authenticator_id in (laptop_id, others_id, new_id("atr"), "not-an-id", new_id("ses")):
        resp = c.delete(f"/v1/auth/authenticators/{authenticator_id}", headers=person["auth"])
        assert (resp.status_code, _code(resp)) == (404, "not_found"), authenticator_id
    assert _login(env, others).status_code == 200  # someone else's passkey is as unknown as a missing one


def test_registration_is_for_the_person_only_and_the_name_is_checked(env):
    c = env["client"]
    s = env["sign_in"](amr=MULTI_FACTOR)
    agent = env["sign_in"](new_id("agt"))
    delegated = env["app"].state.issuer.access_token(sub=s["identity_id"], kind="user", sid=s["session_id"],
                                                     act=new_id("agt"))
    credential = SoftAuthenticator(RP_ID, ORIGIN).create(_registration_options(env, s["auth"]))
    routes = [("POST", "/v1/auth/passkeys/register/options", None),
              ("POST", "/v1/auth/passkeys/register/verify", {"credential": credential}),
              ("GET", "/v1/auth/authenticators", None), ("DELETE", f"/v1/auth/authenticators/{new_id('atr')}", None)]
    for method, path, body in routes:
        assert c.request(method, path, json=body).status_code == 401
        for auth in (agent["auth"], _bearer(delegated)):
            resp = c.request(method, path, json=body, headers=auth)
            assert (resp.status_code, _code(resp)) == (403, "user_required"), (method, path)

    for name, code in (("x" * 101, "validation_failed"), ("Pass\x00key", "invalid_input"),
                       ("\ud800", "validation_failed")):
        # json.dumps escapes a lone surrogate, which the client's own encoder cannot send
        resp = c.post("/v1/auth/passkeys/register/verify", headers={**s["auth"], "content-type": "application/json"},
                      content=json.dumps({"credential": credential, "name": name}))
        assert (resp.status_code, _code(resp)) == (422, code), name
    assert _register_credential(env, s, credential, name="  ").status_code == 201  # refusals spent nothing
    assert _register(env, s, SoftAuthenticator(RP_ID, ORIGIN), name=" Work key ").status_code == 201
    assert _register(env, s, SoftAuthenticator(RP_ID, ORIGIN), name="x" * 100).status_code == 201
    assert [r["name"] for r in _rows(env, "select name from authenticators order by created_at, id")] == \
        ["Passkey", "Work key", "x" * 100]


def test_passkey_actions_audited_and_login_event_written(env, caplog):
    caplog.set_level(logging.DEBUG)
    s = env["sign_in"](amr=MULTI_FACTOR)
    person = s["identity_id"]
    authenticator = SoftAuthenticator(RP_ID, ORIGIN)
    authenticator_id = _register(env, s, authenticator).json()["authenticator_id"]
    first = _login(env, authenticator, headers=PHONE).json()
    again = _login(env, authenticator, headers=PHONE, body={"device": {"device_token": first["device_token"]}}).json()
    assert "device_token" not in again
    challenge_id, options = _login_options(env)
    assert _verify(env, challenge_id, authenticator.get(options, sign_count=1), headers=PHONE).status_code == 401
    assert env["client"].delete(f"/v1/auth/authenticators/{authenticator_id}", headers=s["auth"]).status_code == 204

    assert _audits(env, "auth.passkey.registered") == [
        (person, "user", "authenticator", authenticator_id, "success", None, {})]
    assert _audits(env, "auth.passkey.deleted") == [
        (person, "user", "authenticator", authenticator_id, "success", None, {})]
    assert _audits(env, "auth.login.succeeded") == [
        (person, "user", "session", session_id, "success", None, {"method": "passkey"})
        for session_id in (first["session_id"], again["session_id"])]
    assert _audits(env, "auth.login.failed") == [
        (None, "anonymous", "challenge", challenge_id, "denied", "sign_count_regression", {"method": "passkey"})]
    device_id = env["identity"].devices[first["device_token"]]["device_id"]
    assert _logins(env) == [
        {"identity_id": person, "method": "passkey", "result": "success", "reason": None, "device_id": device_id,
         "ip": CLIENT_IP, "user_agent": CLIENT_UA}] * 2 + [
        {"identity_id": None, "method": "passkey", "result": "failure", "reason": "sign_count_regression",
         "device_id": None, "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    # The new device is told of once, through the sign-in completion OTP shares.
    assert _events(env, "security.detected") == [
        {"kind": "new_device_login", "severity": "low", "session_id": first["session_id"]}]

    [row] = _rows(env, "select credential_id, public_key from authenticators")
    secrets = [b64url(row["credential_id"]), row["credential_id"].hex(), b64url(row["public_key"]),
               row["public_key"].hex(), b64url(person.encode()), first["refresh_token"], first["device_token"]]
    outbox = json.dumps(_rows(env, "select type, subject, data from event_outbox"), default=str)
    logins = json.dumps(_rows(env, "select * from login_events"), default=str)
    for where in (outbox, logins, caplog.text):
        for value in secrets:
            assert value not in where
    assert "sign_count_regression" in caplog.text  # the reason is logged, as a code
    for record in _events(env, "audit.recorded"):
        assert record["resource_id"] is None or record["resource_id"][:4] in ("chl_", "ses_", "atr_")
        assert person not in json.dumps(record["details"])


def test_concurrent_assertions_with_same_count_only_one_passes(env, monkeypatch):
    from aalai_authentication import passkeys

    person, authenticator = _passkey(env)
    assert _login(env, authenticator, sign_count=1).status_code == 200
    # A cloned passkey: two assertions with one count, each for its own challenge.
    assertions = [(challenge_id, authenticator.get(options, sign_count=7))
                  for challenge_id, options in (_login_options(env), _login_options(env))]
    meeting, verify = threading.Barrier(2), passkeys.verify_authentication_response

    def verify_together(**kwargs):
        try:  # both have read the stored count before either writes it, unless the row is locked
            meeting.wait(2)
        except threading.BrokenBarrierError:
            pass  # the other waits on the row: go on alone
        return verify(**kwargs)

    monkeypatch.setattr(passkeys, "verify_authentication_response", verify_together)
    results = _race(env["app"], [lambda c, a=a: _verify(env, *a, client=c) for a in assertions])
    assert sorted(r.status_code for r in results) == [200, 401], [r.text for r in results]
    assert _rows(env, "select sign_count from authenticators") == [{"sign_count": 7}]
    assert _reasons(env) == ["sign_count_regression"]
    assert len(_rows(env, "select 1 from sessions where amr = '{passkey,mfa}'")) == 2


def test_non_active_identity_refused_after_valid_passkey(env):
    person, authenticator = _passkey(env)
    identity_id = person["identity_id"]
    env["identity"].identities[identity_id]["status"] = "suspended"
    assert _refusal(_login(env, authenticator, user_verified=False)) == (401, *INVALID)  # no proof, no state told
    challenge_id, options = _login_options(env)
    resp = _verify(env, challenge_id, authenticator.get(options))
    assert (resp.status_code, _code(resp)) == (403, "account_unavailable")
    assert _rows(env, "select 1 from sessions where amr = '{passkey,mfa}'") == [] and env["identity"].devices == {}
    assert _audits(env, "auth.login.failed")[-1] == (
        None, "anonymous", "challenge", challenge_id, "denied", "account_unavailable", {"method": "passkey"})
    assert [(r["identity_id"], r["result"], r["reason"]) for r in _logins(env)] == [
        (None, "failure", "user_not_verified"), (identity_id, "failure", "account_unavailable")]
    assert _audits(env, "auth.login.succeeded") == []
    assert _refusal(_verify(env, challenge_id, authenticator.get(options))) == (401, *INVALID)  # spent


def test_passkey_store_down_is_503(env):
    kv = env["kv"]
    person, authenticator = _passkey(env, env["sign_in"](amr=MULTI_FACTOR))
    challenge_id, options = _login_options(env)
    assertion = authenticator.get(options)
    credential = SoftAuthenticator(RP_ID, ORIGIN).create(_registration_options(env, person["auth"]))

    def unavailable(resp, code="passkey_store_unavailable"):
        assert (resp.status_code, _code(resp)) == (503, code), resp.text

    for down in ("reads_down", "writes_down"):
        setattr(kv, down, True)
        unavailable(_verify(env, challenge_id, assertion))
        if down == "writes_down":  # issuing a challenge only writes
            unavailable(env["client"].post("/v1/auth/passkeys/login/options"))
        # With reads down, the access token cannot be checked either.
        expected = "session_store_unavailable" if down == "reads_down" else "passkey_store_unavailable"
        unavailable(env["client"].post("/v1/auth/passkeys/register/options", headers=person["auth"]), expected)
        unavailable(_register_credential(env, person, credential), expected)
        setattr(kv, down, False)
    # Nothing was accepted, and nothing was spent.
    assert _verify(env, challenge_id, assertion).status_code == 200
    assert _register_credential(env, person, credential).status_code == 201


class NoSender:
    def send(self, channel, destination, code, purpose):
        pass


def test_console_origin_admitted_only_in_dev(env):
    defaults = AuthSettings(service_name="authentication", port=0)
    assert CONSOLE_ORIGIN not in defaults.webauthn_origins and ORIGIN in defaults.webauthn_origins
    for name, admitted in (("dev", True), ("test", False), ("prod", False)):
        settings = env["settings"].model_copy(update={"env": name})
        assert (CONSOLE_ORIGIN in settings.passkey_origins) is admitted, name
        assert set(settings.webauthn_origins) <= set(settings.passkey_origins)
        assert CONSOLE_ORIGIN not in settings.webauthn_origins  # the defaults are never widened

    for name, sender, codes in (("dev", None, (201, 200)), ("prod", NoSender(), (400, 401))):
        app = build_app(env["settings"].model_copy(update={"env": name}), kv=MemoryKV(), clock=env["clock"],
                        identity=env["identity"], otp_sender=sender)
        client = TestClient(app, raise_server_exceptions=False)
        s = env["sign_in"](amr=MULTI_FACTOR)
        portal = SoftAuthenticator(RP_ID, ORIGIN)
        assert _register(env, s, portal, client=client).status_code == 201
        console = _register(env, s, SoftAuthenticator(RP_ID, CONSOLE_ORIGIN), client=client)
        assert console.status_code == codes[0], (name, console.text)
        signed_in = _login(env, portal, client=client, origin=CONSOLE_ORIGIN)
        assert signed_in.status_code == codes[1], (name, signed_in.text)
