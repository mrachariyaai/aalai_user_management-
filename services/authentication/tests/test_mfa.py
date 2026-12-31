"""TOTP, the MFA step after a sign-in with a code, recovery codes, and who may change a sign-in factor."""
import hashlib
import hmac
import json
import logging
import re
import threading
import time
from datetime import datetime

import jwt
import pyotp
import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_authentication.identity_client import DeviceInfo
from aalai_authentication.main import build_app
from aalai_authentication.settings import AuthSettings
from aalai_common.access import AccessClass, StaticAuthz, access
from aalai_common.app import create_service
from aalai_common.config import ServiceSettings
from aalai_common.context import RequestContext
from aalai_common.ids import is_valid_id, new_id
from aalai_common.keys import FieldCipher, LocalKeyManager
from aalai_common.kv import MemoryKV, RedisKV
from aalai_common.migrate import apply_migrations
from aalai_common.testing import TempRedis
from aalai_common.tokens import JwksCache, SessionRevocations, TokenVerifier
from soft_authenticator import SoftAuthenticator

EMAIL, OTHER_EMAIL = "person@example.com", "other@example.com"
CLIENT_IP, CLIENT_UA = "203.0.113.7", "TestPhone/1.0"
PHONE = {"X-Forwarded-For": CLIENT_IP, "User-Agent": CLIENT_UA}
TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}
LOGIN_FIELDS = "identity_id, method, result, reason, device_id, ip, user_agent"
RP_ID, ORIGIN = "localhost", "http://localhost:3100"
MFA_AMR = ("otp", "totp", "mfa")
STEP = 30  # seconds in a TOTP time step
NOT_ENABLED = {"enabled": False, "id": None, "confirmed_at": None}


@pytest.fixture(autouse=True)
def early_clock(env):
    """The app's clock 1 s into a TOTP step ten steps ago.

    A test then has whole steps to use before it moves the clock on, and the tokens minted
    meanwhile stay valid in real time (the verifier checks ``iat`` against the real clock).
    """
    env["clock"].offset = -(time.time() % STEP) - 10 * STEP + 1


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


def _error(resp) -> str:
    return resp.json()["error"]["code"]


def _claims(access_token: str) -> dict:
    return jwt.decode(access_token, options={"verify_signature": False})


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def _later(env, seconds: float) -> None:
    env["clock"].offset += seconds


def _next_step(env) -> None:
    """On to the next TOTP step, and past the 30 s a destination waits between codes."""
    _later(env, 31)


def _master(env) -> LocalKeyManager:
    return LocalKeyManager.load_or_create(env["settings"].master_key_path)


def _person(env, email: str = EMAIL) -> dict:
    """A person with an account under ``email``, and a session of theirs from a code alone."""
    return env["sign_in"](env["identity"].create_identity("user", {"type": "email", "value": email})["id"])


def _mfa_session(env, person: dict, amr=MFA_AMR) -> dict:
    return env["sign_in"](person["identity_id"], amr=amr)


def _totp(env, secret: str, steps: int = 0) -> str:
    """The code of ``secret`` for the time step ``steps`` away from the app's clock."""
    return pyotp.TOTP(secret).at(env["clock"]() + steps * STEP)


def _wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1000000:06d}"


def _enroll(env, auth: dict) -> dict:
    resp = env["client"].post("/v1/auth/totp/enroll", headers=auth)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _confirm(env, auth: dict, code: str):
    return env["client"].post("/v1/auth/totp/confirm", headers=auth, json={"code": code})


def _with_totp(env, person: dict) -> dict:
    """Enrol and confirm a TOTP for ``person`` with this step's code: the enrolment."""
    enrolled = _enroll(env, person["auth"])
    resp = _confirm(env, person["auth"], _totp(env, enrolled["secret"]))
    assert resp.status_code == 200, resp.text
    return enrolled


def _recovery_codes(env, auth: dict) -> list[str]:
    resp = env["client"].post("/v1/auth/recovery-codes", headers=auth)
    assert resp.status_code == 201, resp.text
    return resp.json()["codes"]


def _recovery_hash(env, identity_id: str, code: str) -> str:
    key = _master(env).derive("authentication:recovery-code:v1")
    return hmac.new(key, f"{identity_id}:{code.replace('-', '')}".encode(), hashlib.sha256).hexdigest()


def _authenticators(env, auth: dict) -> dict:
    resp = env["client"].get("/v1/auth/authenticators", headers=auth)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _register_passkey(env, auth: dict, authenticator: SoftAuthenticator):
    options = env["client"].post("/v1/auth/passkeys/register/options", headers=auth)
    assert options.status_code == 200, options.text
    return env["client"].post("/v1/auth/passkeys/register/verify", headers=auth,
                              json={"credential": authenticator.create(options.json())})


def _sign_in(env, email: str = EMAIL, *, client=None, headers=None, **body):
    """Sign in with a code sent to ``email``, as the dev inbox received it: the answer of the verify."""
    c = client or env["client"]
    sent = c.post("/v1/auth/otp/send", json={"channel": "email", "destination": email, "purpose": "signin"})
    assert sent.status_code == 202, sent.text
    code = c.post("/v1/auth/dev/inbox", json={"destination": email}).json()["codes"][0]["code"]
    return c.post("/v1/auth/otp/verify", headers=headers or {},
                  json={"otp_id": sent.json()["otp_id"], "code": code, **body})


def _mfa_token(env, email: str = EMAIL, **kwargs) -> str:
    resp = _sign_in(env, email, **kwargs)
    assert resp.status_code == 200 and resp.json()["status"] == "mfa_required", resp.text
    return resp.json()["mfa_token"]


def _mfa(env, token: str, method: str, code: str, *, client=None, headers=None, **body):
    return (client or env["client"]).post("/v1/auth/mfa/verify", headers=headers or {},
                                          json={"mfa_token": token, "method": method, "code": code, **body})


def _mfa_key(token: str) -> str:
    return "mfa:" + hashlib.sha256(token.encode()).hexdigest()


# TOTP


def test_totp_enroll_confirm_and_secret_encrypted_at_rest(env):
    c, person = env["client"], _person(env)
    sub, auth = person["identity_id"], person["auth"]
    resp = c.post("/v1/auth/totp/enroll", headers=auth)
    assert resp.status_code == 201, resp.text
    assert resp.headers["cache-control"] == "no-store"
    enrolled = resp.json()
    assert set(enrolled) == {"authenticator_id", "secret", "otpauth_uri"}
    atr, secret = enrolled["authenticator_id"], enrolled["secret"]
    assert is_valid_id(atr, "atr") and re.fullmatch(r"[A-Z2-7]{32}", secret)  # 160 random bits, base32
    assert enrolled["otpauth_uri"] == f"otpauth://totp/AALAI:{sub}?secret={secret}&issuer=AALAI"

    # Kept encrypted and bound to its own row; not in use until it is confirmed.
    [row] = _rows(env, "select id, identity_id, type, secret_enc, code_hash, last_used_step, confirmed_at,"
                       " revoked_at from authenticators")
    assert {k: v for k, v in row.items() if k != "secret_enc"} == {
        "id": atr, "identity_id": sub, "type": "totp", "code_hash": None, "last_used_step": None,
        "confirmed_at": None, "revoked_at": None}
    assert row["secret_enc"].startswith("v1.") and secret not in row["secret_enc"]
    cipher = FieldCipher(_master(env).derive("authentication:totp:v1"))
    assert cipher.decrypt(row["secret_enc"], aad=atr) == secret
    with pytest.raises(ValueError):
        cipher.decrypt(row["secret_enc"], aad=new_id("atr"))
    assert _authenticators(env, auth)["totp"] == NOT_ENABLED
    assert "access_token" in _sign_in(env).json()  # no second factor asked for yet

    # A new enrolment replaces an unconfirmed one at once.
    again = _enroll(env, auth)
    assert again["secret"] != secret and again["authenticator_id"] != atr
    assert _rows(env, "select id from authenticators where revoked_at is null") == [{"id": again["authenticator_id"]}]
    for code in (_totp(env, secret), "12345", "1234567", "12345a", "", "١٢٣٤٥٦"):
        resp = _confirm(env, auth, code)
        assert (resp.status_code, _error(resp)) == (400, "invalid_totp_code"), code
    code = _totp(env, again["secret"])
    resp = _confirm(env, auth, f" {code[:3]} {code[3:]} ")  # as authenticator apps show it
    assert resp.status_code == 200, resp.text
    status = resp.json()
    assert status == {"enabled": True, "id": again["authenticator_id"], "confirmed_at": status["confirmed_at"]}
    assert _authenticators(env, auth)["totp"] == status
    [row] = _rows(env, "select confirmed_at, last_used_step from authenticators where id = :id",
                  id=again["authenticator_id"])
    assert row == {"confirmed_at": datetime.fromisoformat(status["confirmed_at"]),
                   "last_used_step": int(env["clock"]() // STEP)}  # its code is used up
    resp = _confirm(env, _mfa_session(env, person)["auth"], _totp(env, again["secret"], 1))
    assert (resp.status_code, _error(resp)) == (409, "totp_not_enrolled")  # nothing is left to confirm


def test_totp_code_replay_rejected(env):
    person = _person(env)
    secret = _enroll(env, person["auth"])["secret"]
    for steps in (-2, 2):  # the window is one step (30 s) either side
        assert _error(_confirm(env, person["auth"], _totp(env, secret, steps))) == "invalid_totp_code", steps
    assert _confirm(env, person["auth"], _totp(env, secret)).status_code == 200  # this step is used now

    token = _mfa_token(env)
    for steps in (0, -1, -2, 2):  # the step used, an older one, and two outside the window
        resp = _mfa(env, token, "totp", _totp(env, secret, steps))
        assert (resp.status_code, _error(resp)) == (400, "invalid_mfa_code"), steps
    assert _mfa(env, token, "totp", _totp(env, secret, 1)).status_code == 200  # the next step, in the window

    _next_step(env)  # the step just used is now the current one
    token = _mfa_token(env)
    assert _error(_mfa(env, token, "totp", _totp(env, secret))) == "invalid_mfa_code"
    assert _mfa(env, token, "totp", _totp(env, secret, 1)).status_code == 200
    assert _rows(env, "select last_used_step from authenticators") == [
        {"last_used_step": int(env["clock"]() // STEP) + 1}]


# The MFA step


def test_otp_login_with_totp_requires_mfa_step(env):
    c, kv, identity = env["client"], env["kv"], env["identity"]
    person = _person(env)
    sub = person["identity_id"]
    secret = _with_totp(env, person)["secret"]
    sessions = _rows(env, "select id from sessions")
    touched, touch = [], identity.touch_device
    identity.touch_device = lambda identity_id, device: touched.append(device) or touch(identity_id, device)
    _next_step(env)

    resp = _sign_in(env, headers=PHONE, device={"name": "Phone", "platform": "android"}, refresh_delivery="cookie")
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store" and "set-cookie" not in resp.headers
    token = resp.json()["mfa_token"]
    assert resp.json() == {"status": "mfa_required", "mfa_token": token, "methods": ["totp", "recovery_code"]}
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)  # 32 random bytes, base64url
    # No session and no device yet. The KV keeps the token's SHA-256, never the token, nor the device in clear.
    assert _rows(env, "select id from sessions") == sessions and touched == []
    raw = kv.get(_mfa_key(token))
    assert token not in raw and "Phone" not in raw and "android" not in raw
    record = json.loads(raw)
    assert (record["identity_id"], record["amr"]) == (sub, ["otp"]) and is_valid_id(record["challenge_id"], "mfc")
    assert _logins(env)[-1] == {"identity_id": sub, "method": "otp", "result": "mfa_required", "reason": None,
                                "device_id": None, "ip": CLIENT_IP, "user_agent": CLIENT_UA}

    # The session is for the device, and in the delivery, of the request that began the sign-in.
    resp = _mfa(env, token, "totp", _totp(env, secret), headers=PHONE)
    assert resp.status_code == 200, resp.text
    done = resp.json()
    assert set(done) == TOKEN_FIELDS - {"refresh_token"} | {"device_token"}
    assert resp.headers["set-cookie"].startswith("aalai_rt=") and resp.headers["cache-control"] == "no-store"
    claims = _claims(done["access_token"])
    assert (claims["sub"], claims["sid"], claims["amr"]) == (sub, done["session_id"], ["otp", "totp", "mfa"])
    assert touched == [DeviceInfo(name="Phone", platform="android", user_agent=CLIENT_UA)]
    device_id = identity.devices[done["device_token"]]["device_id"]
    assert _rows(env, "select identity_id, device_id, amr, ip, user_agent from sessions where id = :id",
                 id=done["session_id"]) == [{"identity_id": sub, "device_id": device_id, "amr": ["otp", "totp", "mfa"],
                                             "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    assert _error(_mfa(env, token, "totp", _totp(env, secret, 1))) == "invalid_mfa_token"  # used up
    assert kv.get(_mfa_key(token)) is None

    # The step's own request may name the same device again, and a delivery of its own.
    _next_step(env)
    known = {"device_token": done["device_token"]}
    token = _mfa_token(env, device=known, refresh_delivery="cookie")
    resp = _mfa(env, token, "totp", _totp(env, secret), device=known, refresh_delivery="body")
    assert set(resp.json()) == TOKEN_FIELDS  # a known device: no new device token
    assert "set-cookie" not in resp.headers

    # An account that became unavailable meanwhile is told so only after a right second factor.
    _next_step(env)
    token = _mfa_token(env)
    challenge_id = json.loads(kv.get(_mfa_key(token)))["challenge_id"]
    assert challenge_id != record["challenge_id"]  # every token has its own
    identity.identities[sub]["status"] = "suspended"
    assert _error(_mfa(env, token, "totp", _wrong(_totp(env, secret)), headers=PHONE)) == "invalid_mfa_code"
    resp = _mfa(env, token, "totp", _totp(env, secret), headers=PHONE)
    assert (resp.status_code, _error(resp)) == (403, "account_unavailable")
    assert len(_rows(env, "select 1 from sessions where 'mfa' = any(amr)")) == 2
    assert _audits(env, "auth.login.failed") == [
        (None, "anonymous", "mfa_challenge", challenge_id, "denied", "account_unavailable", {"method": "otp"})]
    assert _logins(env)[-2:] == [
        {"identity_id": sub, "method": "totp", "result": "failure", "reason": "invalid_mfa_code", "device_id": None,
         "ip": CLIENT_IP, "user_agent": CLIENT_UA},
        {"identity_id": sub, "method": "otp", "result": "failure", "reason": "account_unavailable",
         "device_id": None, "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    identity.identities[sub]["status"] = "active"

    # A passkey sign-in is multi-factor on its own: it is asked for nothing more.
    mfa = _mfa_session(env, person)
    passkey = SoftAuthenticator(RP_ID, ORIGIN)
    assert _register_passkey(env, mfa["auth"], passkey).status_code == 201
    options = c.post("/v1/auth/passkeys/login/options").json()
    resp = c.post("/v1/auth/passkeys/login/verify",
                  json={"challenge_id": options["challenge_id"], "credential": passkey.get(options["options"])})
    assert resp.status_code == 200 and _claims(resp.json()["access_token"])["amr"] == ["passkey", "mfa"]


def test_passkey_holder_without_totp_gets_a_recovery_only_mfa_token_on_otp_sign_in(env):
    """A sign-in by a code for someone holding a passkey but no TOTP gets its session, which manages no
    factor, and beside it an MFA token for recovery only: with it and a second channel, a person who
    lost their passkey can still recover the account and replace it."""
    kv = env["kv"]
    person = _person(env)
    sub = person["identity_id"]
    # With no second factor held, the answer is as it always was: a session, and nothing more.
    resp = _sign_in(env)
    assert resp.status_code == 200, resp.text
    assert set(resp.json()) == TOKEN_FIELDS | {"device_token"}
    assert _register_passkey(env, person["auth"], SoftAuthenticator(RP_ID, ORIGIN)).status_code == 201
    _next_step(env)

    resp = _sign_in(env, headers=PHONE, device={"name": "Phone"}, refresh_delivery="cookie")
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store" and resp.headers["set-cookie"].startswith("aalai_rt=")
    done = resp.json()
    assert set(done) == TOKEN_FIELDS - {"refresh_token"} | {"device_token", "mfa_token", "methods"}
    assert done["methods"] == ["recovery"]
    token = done["mfa_token"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)  # 32 random bytes, base64url, as every MFA token
    assert (_claims(done["access_token"])["sub"], _claims(done["access_token"])["amr"]) == (sub, ["otp"])
    assert _logins(env)[-1]["result"] == "success"  # a session was made: no MFA step was asked for

    # The KV keeps it as any MFA token, for as long: the first factor, which recovery must differ from.
    raw = kv.get(_mfa_key(token))
    assert token not in raw and "Phone" not in raw
    record = json.loads(raw)
    assert (record["identity_id"], record["method"], record["amr"], record["methods"]) == \
        (sub, "otp", ["otp"], ["recovery"])
    assert record["first_factor"] and record["delivery"] == "cookie"
    assert record["expires_at"] == pytest.approx(env["clock"]() + 300, abs=5)

    # The session from a code alone still manages no factor.
    for method, path in (("POST", "/v1/auth/totp/enroll"), ("POST", "/v1/auth/recovery-codes"),
                         ("POST", "/v1/auth/passkeys/register/options")):
        refused = env["client"].request(method, path, headers=_bearer(done["access_token"]))
        assert (refused.status_code, _error(refused)) == (403, "mfa_required"), path

    # With a TOTP in use, the MFA step is asked for instead, as before.
    _with_totp(env, _mfa_session(env, person))
    _next_step(env)
    resp = _sign_in(env)
    assert resp.json() == {"status": "mfa_required", "mfa_token": resp.json()["mfa_token"],
                           "methods": ["totp", "recovery_code"]}


def test_recovery_only_mfa_token_is_refused_at_the_totp_step(env):
    c, kv = env["client"], env["kv"]
    person = _person(env)
    assert _register_passkey(env, person["auth"], SoftAuthenticator(RP_ID, ORIGIN)).status_code == 201
    codes = _recovery_codes(env, _mfa_session(env, person)["auth"])
    _next_step(env)
    token = _sign_in(env).json()["mfa_token"]
    multi_factor = "select id from sessions where 'mfa' = any(amr)"
    before = _rows(env, multi_factor)

    # It completes no sign-in: not with a TOTP code, nor with a recovery code, which stays unspent.
    for method, code in (("totp", "123456"), ("recovery_code", codes[0]), ("recovery_code", codes[1])):
        resp = _mfa(env, token, method, code)
        assert (resp.status_code, _error(resp)) == (400, "invalid_mfa_token"), method
    assert _rows(env, multi_factor) == before
    assert _authenticators(env, _mfa_session(env, person)["auth"])["recovery_codes_left"] == 10
    assert kv.get(_mfa_key(token) + ":attempts") is None  # and counts no attempt
    assert [r["reason"] for r in _logins(env)[-3:]] == ["invalid_mfa_token"] * 3

    # It is still good for recovery, for as long as any MFA token: 300 s.
    recovery = {"channel": "email", "destination": OTHER_EMAIL, "purpose": "recovery", "mfa_token": token}
    assert c.post("/v1/auth/otp/send", json=recovery).status_code == 202
    _later(env, 300)
    resp = c.post("/v1/auth/otp/send", json=recovery)
    assert (resp.status_code, _error(resp)) == (401, "recovery_failed")
    assert kv.get(_mfa_key(token)) is None


def test_mfa_token_is_bound_to_its_device_works_once_and_expires(env):
    person = _person(env)
    secret = _with_totp(env, person)["secret"]
    _next_step(env)
    token = _mfa_token(env, device={"name": "Phone"})
    resp = _mfa(env, token, "totp", _totp(env, secret), device={"name": "Elsewhere"})
    assert (resp.status_code, _error(resp)) == (400, "invalid_mfa_token")
    assert _error(_mfa(env, token, "totp", _totp(env, secret))) == "invalid_mfa_token"  # shown elsewhere: dead
    for token in ("", "x" * 600, "not-a-token", new_id("mfc")):
        assert _error(_mfa(env, token, "totp", _totp(env, secret))) == "invalid_mfa_token"

    _next_step(env)
    token = _mfa_token(env)
    _later(env, 300)
    assert _error(_mfa(env, token, "totp", _totp(env, secret))) == "invalid_mfa_token"  # 300 s, and no more
    assert len(_rows(env, "select 1 from sessions where 'mfa' = any(amr)")) == 0


def test_mfa_token_five_attempts_then_dead(env):
    person = _person(env)
    codes = _recovery_codes(env, person["auth"])
    secret = _with_totp(env, person)["secret"]
    _next_step(env)
    token = _mfa_token(env)
    resp = _mfa(env, token, "password", "x")
    assert (resp.status_code, _error(resp)) == (422, "validation_failed")  # no attempt: refused unread
    wrong = [("totp", _wrong(_totp(env, secret))), ("recovery_code", "AAAAA-AAAAA"), ("totp", "abc"),
             ("recovery_code", "not a recovery code"), ("totp", _wrong(_wrong(_totp(env, secret))))]
    for method, code in wrong:
        resp = _mfa(env, token, method, code)
        assert (resp.status_code, _error(resp)) == (400, "invalid_mfa_code"), (method, code)
    for method, code in (("totp", _totp(env, secret)), ("recovery_code", codes[0])):
        assert _error(_mfa(env, token, method, code)) == "invalid_mfa_token", method
    assert env["kv"].get(_mfa_key(token)) is None

    # The fifth attempt may still be the right one, and the dead token spent no code.
    _next_step(env)
    token = _mfa_token(env)
    for method, code in wrong[:4]:
        assert _error(_mfa(env, token, method, code)) == "invalid_mfa_code"
    assert _mfa(env, token, "totp", _totp(env, secret)).status_code == 200
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 10


def test_mfa_store_down_is_503(env, monkeypatch):
    kv = env["kv"]
    person = _person(env)
    secret = _with_totp(env, person)["secret"]
    _next_step(env)
    token = _mfa_token(env)
    for down in ("reads_down", "writes_down"):
        setattr(kv, down, True)
        resp = _mfa(env, token, "totp", _totp(env, secret))
        assert (resp.status_code, _error(resp)) == (503, "mfa_store_unavailable"), down
        setattr(kv, down, False)
    assert _mfa(env, token, "totp", _totp(env, secret)).status_code == 200  # nothing was counted or spent

    # The person's lock and their count of wrong codes are kept there too: neither is ever skipped.
    get, incr = kv.get, kv.incr

    def unreachable(*args):
        raise ConnectionError("key-value store unreachable (test)")

    _next_step(env)
    token = _mfa_token(env)
    monkeypatch.setattr(kv, "incr", lambda key, ttl_s=None: (unreachable if key.startswith("mfa-identity:")
                                                              else incr)(key, ttl_s))
    resp = _mfa(env, token, "totp", _wrong(_totp(env, secret)))
    assert (resp.status_code, _error(resp)) == (503, "mfa_store_unavailable")  # a wrong code it cannot count
    monkeypatch.setattr(kv, "incr", incr)
    monkeypatch.setattr(kv, "get", lambda key: (unreachable if key.endswith(":lock") else get)(key))
    resp = _mfa(env, token, "totp", _totp(env, secret))
    assert (resp.status_code, _error(resp)) == (503, "mfa_store_unavailable")  # a lock it cannot read
    monkeypatch.setattr(kv, "get", get)
    assert _mfa(env, token, "totp", _totp(env, secret)).status_code == 200


def _at_hour_start(env) -> None:
    """On to 1 s into the next hour by the app's clock, and so into a TOTP step: a failure window to itself.

    Only public routes are called after it: an access token minted ahead of the real clock is refused.
    """
    _later(env, 3600 - env["clock"]() % 3600 + 1)


def _lockouts(env) -> list[tuple]:
    rows = _rows(env, "select subject, data from event_outbox where type = 'security.detected' order by seq")
    return [(r["subject"], r["data"]) for r in rows if r["data"]["kind"] == "mfa_lockout"]


def test_mfa_failures_per_identity_lock_mfa_and_raise_alarm(env):
    kv = env["kv"]
    person = _person(env)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    secret = _with_totp(env, person)["secret"]
    other = _person(env, OTHER_EMAIL)
    theirs = _with_totp(env, other)["secret"]
    factors = "select id, revoked_at, last_used_step, last_used_at from authenticators order by id"
    _at_hour_start(env)

    # Ten wrong codes in an hour, TOTP and recovery code alike, over four MFA tokens none of which ran out.
    answers, tokens = [], []
    for tries in (3, 3, 3, 1):
        _next_step(env)
        tokens.append(token := _mfa_token(env))
        for n in range(tries):
            method, code = ("totp", _wrong(_totp(env, secret))) if n % 2 == 0 else ("recovery_code", "AAAAA-AAAAA")
            resp = _mfa(env, token, method, code)
            answers.append((resp.status_code, _error(resp)))
    assert answers == [(400, "invalid_mfa_code")] * 9 + [(429, "mfa_locked")]
    assert resp.headers["retry-after"] == "900"
    assert kv.get(f"mfa-identity:{sub}:lock") is not None  # kept under their AALAI ID, in authentication's KV
    assert kv.get(f"mfa-identity:{other['identity_id']}:lock") is None

    # The eleventh, with a right code, is refused before it is counted or compared: nothing is spent.
    before = _rows(env, factors)
    for token in (tokens[-1], tokens[0]):
        for method, code in (("totp", _totp(env, secret)), ("recovery_code", codes[0])):
            resp = _mfa(env, token, method, code)
            assert (resp.status_code, _error(resp)) == (429, "mfa_locked"), method
            assert 0 < int(resp.headers["retry-after"]) <= 900
    assert (kv.get(_mfa_key(tokens[-1]) + ":attempts"), kv.get(_mfa_key(tokens[0]) + ":attempts")) == ("1", "3")
    assert _rows(env, factors) == before
    _next_step(env)
    resp = _mfa(env, _mfa_token(env), "recovery_code", codes[0])  # a first factor still works; MFA does not
    assert (resp.status_code, _error(resp)) == (429, "mfa_locked")
    assert _mfa(env, _mfa_token(env, OTHER_EMAIL), "totp", _totp(env, theirs)).status_code == 200  # only theirs

    # The alarm is raised once, naming nobody; every refusal is recorded.
    assert _lockouts(env) == [(None, {"kind": "mfa_lockout", "severity": "high"})]
    reasons = ["invalid_mfa_code"] * 9 + ["mfa_locked"] * 6
    assert [a[5] for a in _audits(env, "auth.mfa.failed")] == reasons
    assert [(r["identity_id"], r["reason"]) for r in _logins(env) if r["result"] == "failure"] == [
        (sub, reason) for reason in reasons]


def test_mfa_lock_does_not_rearm_after_expiry(env):
    person = _person(env)
    codes = _recovery_codes(env, person["auth"])
    secret = _with_totp(env, person)["secret"]
    _at_hour_start(env)

    def fail(times: int) -> list[tuple]:
        """``times`` wrong TOTP codes, over as many MFA tokens as that takes: the answers."""
        answers = []
        while len(answers) < times:
            _next_step(env)
            token = _mfa_token(env)
            for _ in range(min(5, times - len(answers))):
                resp = _mfa(env, token, "totp", _wrong(_totp(env, secret)))
                answers.append((resp.status_code, _error(resp)))
        return answers

    assert fail(10) == [(400, "invalid_mfa_code")] * 9 + [(429, "mfa_locked")]
    _later(env, 890)
    resp = _mfa(env, _mfa_token(env), "recovery_code", codes[0])
    assert (resp.status_code, _error(resp)) == (429, "mfa_locked")
    assert 0 < int(resp.headers["retry-after"]) <= 10  # 15 minutes, and no more

    # Once the lock is over the count starts again from zero: one more wrong code is only a wrong code.
    _later(env, 10)
    _next_step(env)
    token = _mfa_token(env)
    resp = _mfa(env, token, "totp", _wrong(_totp(env, secret)))
    assert (resp.status_code, _error(resp)) == (400, "invalid_mfa_code")
    assert _mfa(env, token, "recovery_code", codes[0]).status_code == 200  # the refused attempt spent nothing

    # Ten from then lock it again; the alarm is not raised twice in one window.
    assert fail(9) == [(400, "invalid_mfa_code")] * 8 + [(429, "mfa_locked")]
    assert len(_lockouts(env)) == 1


# Recovery codes


def test_recovery_code_as_second_factor_works_once(env):
    person = _person(env)
    sub = person["identity_id"]
    resp = env["client"].post("/v1/auth/recovery-codes", headers=person["auth"])
    assert resp.status_code == 201, resp.text
    assert resp.headers["cache-control"] == "no-store" and set(resp.json()) == {"codes"}
    codes = resp.json()["codes"]
    assert len(set(codes)) == 10
    assert all(re.fullmatch(r"[A-Z2-7]{5}-[A-Z2-7]{5}", code) for code in codes)  # 50 bits each, base32
    # Only their HMACs are kept, with authentication's own derived key; they are usable at once.
    rows = _rows(env, "select type, name, code_hash, secret_enc, confirmed_at is not null as usable, revoked_at"
                      " from authenticators")
    assert sorted(r.pop("code_hash") for r in rows) == sorted(_recovery_hash(env, sub, code) for code in codes)
    assert rows == [{"type": "recovery_code", "name": None, "secret_enc": None, "usable": True,
                     "revoked_at": None}] * 10
    stored = json.dumps(_rows(env, "select * from authenticators"), default=str)
    assert not any(code in stored or code.replace("-", "") in stored for code in codes)
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 10

    secret = _with_totp(env, person)["secret"]
    _next_step(env)
    token = _mfa_token(env)
    resp = _mfa(env, token, "recovery_code", f"  {codes[0].lower()} ")  # case and spaces do not matter
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["amr"] == ["otp", "recovery_code", "mfa"]
    [used] = _rows(env, "select revoked_at is not null as spent, last_used_at is not null as used"
                        " from authenticators where code_hash = :h", h=_recovery_hash(env, sub, codes[0]))
    assert used == {"spent": True, "used": True}

    _next_step(env)
    token = _mfa_token(env)
    other = _person(env, OTHER_EMAIL)
    theirs = _recovery_codes(env, other["auth"])
    for method, code in (("recovery_code", codes[0]), ("recovery_code", theirs[0]), ("totp", codes[1]),
                         ("recovery_code", _totp(env, secret))):
        assert _error(_mfa(env, token, method, code)) == "invalid_mfa_code", (method, code)
    assert _mfa(env, token, "recovery_code", codes[1].replace("-", " ").lower()).status_code == 200
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 8
    assert _authenticators(env, other["auth"])["recovery_codes_left"] == 10


def test_regenerating_recovery_codes_revokes_old_set(env):
    person = _person(env)
    sub = person["identity_id"]
    first = _recovery_codes(env, person["auth"])
    second = _recovery_codes(env, person["auth"])
    assert not set(first) & set(second)
    rows = _rows(env, "select code_hash, revoked_at from authenticators where type = 'recovery_code'")
    assert len(rows) == 20
    assert {r["code_hash"] for r in rows if r["revoked_at"] is None} == {_recovery_hash(env, sub, c) for c in second}
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 10

    _with_totp(env, person)
    _next_step(env)
    token = _mfa_token(env)
    for code in (first[0], first[9]):
        assert _error(_mfa(env, token, "recovery_code", code)) == "invalid_mfa_code"
    assert _mfa(env, token, "recovery_code", second[0]).status_code == 200

    # Regenerating revokes every code left, and only the new set works.
    third = _recovery_codes(env, _mfa_session(env, person)["auth"])
    assert _rows(env, "select count(*) as n from authenticators where type = 'recovery_code' and revoked_at is null"
                 ) == [{"n": 10}]
    _next_step(env)
    token = _mfa_token(env)
    assert _error(_mfa(env, token, "recovery_code", second[1])) == "invalid_mfa_code"
    assert _mfa(env, token, "recovery_code", third[0]).status_code == 200
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 9


def _recover_with_code(env, code: str, email: str = EMAIL):
    """Account recovery with a recovery code alone: no channel is proved."""
    return env["client"].post("/v1/auth/recovery/verify",
                              json={"identifier": {"type": "email", "value": email}, "recovery_code": code})


def _codes_revoked(sub: str, count: int) -> list[tuple]:
    return [(sub, "user", "authenticator", None, "success", None, {"count": count, "reason": "first_second_factor"})]


def test_first_totp_revokes_recovery_codes_from_other_sessions(env):
    # A token taken from a fresh session (A) makes recovery codes before the person has a second
    # factor; the person then sets up their first, a TOTP, from their own session (B).
    taken = _person(env)
    sub = taken["identity_id"]
    codes = _recovery_codes(env, taken["auth"])
    [made_by] = _rows(env, "select distinct session_id from authenticators where type = 'recovery_code'")
    assert made_by == {"session_id": taken["session_id"]}
    own = env["sign_in"](sub)
    _with_totp(env, own)

    # A's codes end with it, so they can neither recover the account alone nor stand in for the TOTP.
    assert _audits(env, "auth.recovery_codes.revoked") == _codes_revoked(sub, 10)
    assert _authenticators(env, own["auth"])["recovery_codes_left"] == 0
    resp = _recover_with_code(env, codes[0])
    assert resp.status_code == 401 and _error(resp) == "recovery_failed", resp.text
    _next_step(env)
    token = _mfa_token(env)
    for code in (codes[0], codes[1]):
        assert _error(_mfa(env, token, "recovery_code", code)) == "invalid_mfa_code"


def test_first_totp_keeps_codes_from_the_confirming_session(env):
    person = _person(env)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)  # the person's own setup, in one session
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 10

    # Once a second factor is held, another TOTP, from another session, leaves the codes alone.
    _next_step(env)
    _with_totp(env, _mfa_session(env, person))
    assert _audits(env, "auth.recovery_codes.revoked") == []
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 10
    resp = _recover_with_code(env, codes[0])
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["sub"] == sub


def test_first_passkey_revokes_recovery_codes_from_other_sessions(env):
    taken = _person(env)
    sub = taken["identity_id"]
    codes = _recovery_codes(env, taken["auth"])
    own = env["sign_in"](sub)
    assert _register_passkey(env, own["auth"], SoftAuthenticator(RP_ID, ORIGIN)).status_code == 201

    assert _audits(env, "auth.recovery_codes.revoked") == _codes_revoked(sub, 10)
    assert _authenticators(env, own["auth"])["recovery_codes_left"] == 0
    resp = _recover_with_code(env, codes[0])
    assert resp.status_code == 401 and _error(resp) == "recovery_failed", resp.text
    # A TOTP added later, with the passkey held, revokes nothing more; A's codes stay ended.
    _with_totp(env, _mfa_session(env, own))
    assert _audits(env, "auth.recovery_codes.revoked") == _codes_revoked(sub, 10)
    _next_step(env)
    token = _mfa_token(env)
    assert _error(_mfa(env, token, "recovery_code", codes[1])) == "invalid_mfa_code"


def test_session_that_added_the_first_passkey_may_make_recovery_codes(env):
    """The person's own setup, in one session from a code alone: a first passkey, then recovery codes."""
    env["clock"].offset = -700  # then on: the session is 300 s old, then 601 s
    person = _person(env)
    sub = person["identity_id"]
    taken = env["sign_in"](sub)
    _later(env, 300)
    own, taken = _refreshed(env, person), _refreshed(env, taken)
    _recovery_codes(env, taken["auth"])  # another session's codes, which the first passkey ends
    assert _register_passkey(env, own["auth"], SoftAuthenticator(RP_ID, ORIGIN)).status_code == 201
    assert _audits(env, "auth.recovery_codes.revoked") == _codes_revoked(sub, 10)
    [added_by] = _rows(env, "select session_id from authenticators where type = 'passkey'")
    assert added_by == {"session_id": own["session_id"]}

    codes = _recovery_codes(env, own["auth"])  # no MFA in its amr, but it added the first second factor
    made_by = _rows(env, "select distinct session_id from authenticators where type = 'recovery_code'"
                         " and revoked_at is null")
    assert made_by == [{"session_id": own["session_id"]}]  # bound to it, as every set is
    assert _audits(env, "auth.recovery_codes.generated")[-1][0] == sub

    # A later second factor revokes nothing: the codes are the person's own.
    assert _register_passkey(env, _mfa_session(env, person)["auth"], SoftAuthenticator(RP_ID, ORIGIN)
                             ).status_code == 201
    assert _audits(env, "auth.recovery_codes.revoked") == _codes_revoked(sub, 10)
    assert _authenticators(env, own["auth"])["recovery_codes_left"] == 10

    # Only while the session is new, as for any first factor.
    _later(env, 301)
    late = _refreshed(env, own)
    resp = env["client"].post("/v1/auth/recovery-codes", headers=late["auth"])
    assert (resp.status_code, _error(resp)) == (403, "mfa_required")
    resp = _recover_with_code(env, codes[0])
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["sub"] == sub

    # A first TOTP is a first second factor as well.
    b = _person(env, OTHER_EMAIL)
    _with_totp(env, b)
    assert len(_recovery_codes(env, b["auth"])) == 10


def test_other_otp_session_cannot_make_recovery_codes_once_a_passkey_is_held(env):
    c = env["client"]
    person = _person(env)
    sub = person["identity_id"]
    other, by_qr = env["sign_in"](sub), env["sign_in"](sub, amr=("qr",))
    resp = _register_passkey(env, person["auth"], SoftAuthenticator(RP_ID, ORIGIN))
    assert resp.status_code == 201, resp.text
    first = resp.json()["authenticator_id"]
    for session in (other, by_qr, env["sign_in"](sub)):  # sessions from one factor, older or newer
        resp = c.post("/v1/auth/recovery-codes", headers=session["auth"])
        assert (resp.status_code, _error(resp)) == (403, "mfa_required"), session["session_id"]
    assert _rows(env, "select 1 from authenticators where type = 'recovery_code'") == []

    # Nor does the session that added it once it is gone: another passkey is the person's now.
    mfa = _mfa_session(env, person)
    assert _register_passkey(env, mfa["auth"], SoftAuthenticator(RP_ID, ORIGIN)).status_code == 201
    assert c.delete(f"/v1/auth/authenticators/{first}", headers=mfa["auth"]).status_code == 204
    resp = c.post("/v1/auth/recovery-codes", headers=person["auth"])
    assert (resp.status_code, _error(resp)) == (403, "mfa_required")
    assert len(_recovery_codes(env, mfa["auth"])) == 10


# Who may change a factor


def test_factor_management_requires_mfa_once_a_second_factor_exists(env):
    c = env["client"]
    a = _person(env)
    one = a["auth"]  # a session from one factor alone

    # Before there is a second factor, one factor may manage them all.
    _recovery_codes(env, one)
    pending = _enroll(env, one)
    assert c.delete(f"/v1/auth/authenticators/{pending['authenticator_id']}", headers=one).status_code == 204
    totp = _with_totp(env, a)

    # From then on, every change needs a multi-factor session. (Only the session that added the first
    # second factor, here "one", may still make recovery codes while it is new: the person's own setup.)
    mfa = _mfa_session(env, a)["auth"]
    other = env["sign_in"](a["identity_id"])["auth"]  # from one factor too, and it added none
    options = c.post("/v1/auth/passkeys/register/options", headers=mfa).json()
    credential = SoftAuthenticator(RP_ID, ORIGIN).create(options)
    factors = "select id, type, revoked_at, confirmed_at, last_used_step from authenticators order by id"
    before = _rows(env, factors)
    for auth, method, path, body in (
            (one, "POST", "/v1/auth/totp/enroll", None),
            (one, "POST", "/v1/auth/totp/confirm", {"code": _totp(env, totp["secret"], 1)}),
            (one, "DELETE", f"/v1/auth/authenticators/{totp['authenticator_id']}", None),
            (one, "DELETE", f"/v1/auth/authenticators/{new_id('atr')}", None),
            (other, "POST", "/v1/auth/recovery-codes", None),
            (one, "POST", "/v1/auth/passkeys/register/options", None),
            (one, "POST", "/v1/auth/passkeys/register/verify", {"credential": credential})):
        resp = c.request(method, path, headers=auth, json=body)
        assert (resp.status_code, _error(resp)) == (403, "mfa_required"), (method, path)
    assert _rows(env, factors) == before
    assert _authenticators(env, one)["recovery_codes_left"] == 10

    # With MFA, all of them. A confirmed TOTP is replaced only once its replacement is confirmed.
    resp = c.post("/v1/auth/passkeys/register/verify", headers=mfa, json={"credential": credential})
    assert resp.status_code == 201, resp.text  # the refused request did not use up the challenge
    passkey_id = resp.json()["authenticator_id"]
    replacement = _enroll(env, mfa)
    _next_step(env)
    token = _mfa_token(env)
    assert _mfa(env, token, "totp", _totp(env, totp["secret"])).status_code == 200  # the old one still works
    assert _confirm(env, mfa, _totp(env, replacement["secret"])).status_code == 200
    assert _rows(env, "select id from authenticators where type = 'totp' and revoked_at is null") == [
        {"id": replacement["authenticator_id"]}]
    _next_step(env)
    token = _mfa_token(env)
    assert _error(_mfa(env, token, "totp", _totp(env, totp["secret"]))) == "invalid_mfa_code"
    assert _mfa(env, token, "totp", _totp(env, replacement["secret"])).status_code == 200
    _recovery_codes(env, mfa)
    for atr in (passkey_id, replacement["authenticator_id"]):
        assert c.delete(f"/v1/auth/authenticators/{atr}", headers=mfa).status_code == 204
    _enroll(env, one)  # no second factor is left: one factor may manage them again

    # A passkey is a second factor too.
    b = _person(env, OTHER_EMAIL)
    one = b["auth"]
    resp = _register_passkey(env, one, SoftAuthenticator(RP_ID, ORIGIN))
    assert resp.status_code == 201, resp.text
    passkey_id = resp.json()["authenticator_id"]
    for method, path in (("POST", "/v1/auth/totp/enroll"), ("POST", "/v1/auth/passkeys/register/options"),
                         ("DELETE", f"/v1/auth/authenticators/{passkey_id}")):
        resp = c.request(method, path, headers=one)
        assert (resp.status_code, _error(resp)) == (403, "mfa_required"), (method, path)
    # Only recovery codes: the session that added the first second factor may make them while it is new.
    assert c.post("/v1/auth/recovery-codes", headers=one).status_code == 201
    resp = c.post("/v1/auth/recovery-codes", headers=env["sign_in"](b["identity_id"])["auth"])
    assert (resp.status_code, _error(resp)) == (403, "mfa_required")
    by_passkey = _mfa_session(env, b, amr=("passkey", "mfa"))["auth"]
    _enroll(env, by_passkey)
    assert c.delete(f"/v1/auth/authenticators/{passkey_id}", headers=by_passkey).status_code == 204


def _refreshed(env, session: dict) -> dict:
    """``session`` carried on by its refresh token: an access token of now, and the session as old as it was."""
    resp = env["client"].post("/v1/auth/token", json={"refresh_token": session["refresh_token"]})
    assert resp.status_code == 200, resp.text
    return {**session, "auth": _bearer(resp.json()["access_token"]), "refresh_token": resp.json()["refresh_token"]}


def test_first_factor_setup_needs_a_fresh_session(env):
    c = env["client"]
    assert AuthSettings.model_fields["factor_setup_max_age_s"].default == 600
    env["clock"].offset = -700  # then on 601 s: an access token minted then is good by the real clock
    a, b = _person(env), _person(env, OTHER_EMAIL)
    old_mfa = _mfa_session(env, a)
    _later(env, 10)
    recent_a, recent_b = env["sign_in"](a["identity_id"]), env["sign_in"](b["identity_id"])
    _later(env, 591)
    stale, stale_b, stale_mfa = (_refreshed(env, s)["auth"] for s in (a, b, old_mfa))  # sessions 601 s old
    recent, recent_b = (_refreshed(env, s)["auth"] for s in (recent_a, recent_b))  # and 591 s old

    # Removing a factor adds none: any session may, as before.
    pending = _enroll(env, recent)
    assert c.delete(f"/v1/auth/authenticators/{pending['authenticator_id']}", headers=stale).status_code == 204

    # Without a second factor, adding one needs a session of the last 600 s; MFA in an old one is no better.
    pending = _enroll(env, recent)
    options = c.post("/v1/auth/passkeys/register/options", headers=recent)
    assert options.status_code == 200, options.text
    credential = SoftAuthenticator(RP_ID, ORIGIN).create(options.json())
    factors = "select id, type, revoked_at, confirmed_at, last_used_step from authenticators order by id"
    before = _rows(env, factors)
    for auth in (stale, stale_mfa):
        for method, path, body in (
                ("POST", "/v1/auth/totp/enroll", None),
                ("POST", "/v1/auth/totp/confirm", {"code": _totp(env, pending["secret"])}),
                ("POST", "/v1/auth/recovery-codes", None),
                ("POST", "/v1/auth/passkeys/register/options", None),
                ("POST", "/v1/auth/passkeys/register/verify", {"credential": credential})):
            resp = c.request(method, path, headers=auth, json=body)
            assert (resp.status_code, _error(resp)) == (403, "reauthentication_required"), (method, path)
    assert _rows(env, factors) == before

    # A fresh session may, each of them; the refused requests used up no challenge.
    assert c.post("/v1/auth/recovery-codes", headers=recent).status_code == 201
    resp = c.post("/v1/auth/passkeys/register/options", headers=recent_b)
    assert resp.status_code == 200, resp.text
    theirs = SoftAuthenticator(RP_ID, ORIGIN).create(resp.json())
    resp = c.post("/v1/auth/passkeys/register/verify", headers=stale_b, json={"credential": theirs})
    assert (resp.status_code, _error(resp)) == (403, "reauthentication_required")
    resp = c.post("/v1/auth/passkeys/register/verify", headers=recent_b, json={"credential": theirs})
    assert resp.status_code == 201, resp.text
    assert _confirm(env, recent, _totp(env, pending["secret"])).status_code == 200

    # Once there is a second factor, the rule for it applies instead, whatever the session's age.
    resp = c.post("/v1/auth/passkeys/register/verify", headers=stale, json={"credential": credential})
    assert (resp.status_code, _error(resp)) == (403, "mfa_required")
    resp = c.post("/v1/auth/passkeys/register/verify", headers=stale_mfa, json={"credential": credential})
    assert resp.status_code == 201, resp.text
    assert c.post("/v1/auth/totp/enroll", headers=stale_mfa).status_code == 201
    resp = c.post("/v1/auth/totp/enroll", headers=stale_b)
    assert (resp.status_code, _error(resp)) == (403, "mfa_required")


def test_deleting_totp_turns_off_the_mfa_step(env):
    c = env["client"]
    person = _person(env)
    totp = _with_totp(env, person)
    other = _person(env, OTHER_EMAIL)
    theirs = _with_totp(env, other)
    mfa = _mfa_session(env, person)["auth"]
    _recovery_codes(env, mfa)
    [recovery_code_id, *_] = [r["id"] for r in _rows(env, "select id from authenticators where type = 'recovery_code'")]
    _next_step(env)
    outstanding = _mfa_token(env)

    # Only one's own TOTP or passkey can be removed: recovery codes go only as a set, by regenerating them.
    for atr in (theirs["authenticator_id"], recovery_code_id, new_id("atr"), "not-an-id", new_id("ses")):
        resp = c.delete(f"/v1/auth/authenticators/{atr}", headers=mfa)
        assert (resp.status_code, _error(resp)) == (404, "not_found"), atr
    assert c.delete(f"/v1/auth/authenticators/{totp['authenticator_id']}", headers=mfa).status_code == 204
    assert _rows(env, "select revoked_at is not null as removed from authenticators where id = :id",
                 id=totp["authenticator_id"]) == [{"removed": True}]
    assert _authenticators(env, mfa)["totp"] == NOT_ENABLED
    resp = c.delete(f"/v1/auth/authenticators/{totp['authenticator_id']}", headers=mfa)
    assert (resp.status_code, _error(resp)) == (404, "not_found")

    # A step begun before is not completed by the removed TOTP; a new sign-in asks for no step.
    assert _error(_mfa(env, outstanding, "totp", _totp(env, totp["secret"]))) == "invalid_mfa_code"
    _next_step(env)
    resp = _sign_in(env)
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["amr"] == ["otp"]
    token = _mfa_token(env, OTHER_EMAIL)  # theirs is untouched
    assert _mfa(env, token, "totp", _totp(env, theirs["secret"])).status_code == 200


# Concurrency


class GatedKV:
    """Holds every reader of an MFA token's record until all the racers have read it."""

    RECORD = re.compile(r"mfa:[0-9a-f]{64}")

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


@pytest.fixture(params=["memory", "redis"])
def race(request, env, tmp_path):
    """The app on the in-memory KV, or on a private redis-server, with every MFA record read gated."""
    server = TempRedis.start(tmp_path / "redis") if request.param == "redis" else None
    kv = GatedKV(RedisKV(server.url, prefix="aalai:authentication:") if server else MemoryKV())
    app = build_app(env["settings"], kv=kv, clock=env["clock"], identity=env["identity"])
    yield kv, app
    if server:
        server.stop()


def _race(kv, app, calls) -> list:
    results, lock = [], threading.Lock()

    def run(call):
        resp = call(TestClient(app, raise_server_exceptions=False))
        with lock:
            results.append(resp)

    kv.barrier = threading.Barrier(len(calls))
    threads = [threading.Thread(target=run, args=(call,)) for call in calls]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    kv.barrier = None
    return results


def test_concurrent_mfa_verify_issues_once(env, race):
    kv, app = race
    client, racers = TestClient(app, raise_server_exceptions=False), 10
    person = _person(env)
    codes = _recovery_codes(env, person["auth"])
    secret = _with_totp(env, person)["secret"]

    # Racers with the one right TOTP code: one session.
    _next_step(env)
    token, code = _mfa_token(env, client=client), _totp(env, secret)
    results = _race(kv, app, [lambda c: _mfa(env, token, "totp", code, client=c)] * racers)
    assert sorted(r.status_code for r in results) == [200] + [400] * (racers - 1), [r.text for r in results]

    # Racers each with another right recovery code: one session, and only the winner's code is spent.
    _next_step(env)
    token = _mfa_token(env, client=client)
    results = _race(kv, app, [lambda c, code=code: _mfa(env, token, "recovery_code", code, client=c)
                              for code in codes])
    assert sorted(r.status_code for r in results) == [200] + [400] * (racers - 1), [r.text for r in results]
    assert {_error(r) for r in results if r.status_code == 400} <= {"invalid_mfa_token"}
    assert _authenticators(env, person["auth"])["recovery_codes_left"] == 9

    # Parallel guesses have five tries between them.
    _next_step(env)
    token = _mfa_token(env, client=client)
    guess = _wrong(_totp(env, secret))
    results = _race(kv, app, [lambda c: _mfa(env, token, "totp", guess, client=c)] * racers)
    assert sorted(_error(r) for r in results) == ["invalid_mfa_code"] * 5 + ["invalid_mfa_token"] * 5
    assert _error(_mfa(env, token, "totp", _totp(env, secret), client=client)) == "invalid_mfa_token"
    assert len(_rows(env, "select 1 from sessions where 'mfa' = any(amr) and identity_id = :i",
                     i=person["identity_id"])) == 2


# PLATFORM routes, and the records kept


def _probe(env, pg, *, admin: str) -> TestClient:
    """Another AALAI service with a PLATFORM route: it checks tokens as every service does."""
    router = APIRouter()

    @router.get("/v1/probe/platform")
    def platform(ctx: RequestContext = access(AccessClass.PLATFORM, "platform.probe.read")):
        return {"sub": ctx.principal.sub, "amr": ctx.principal.amr}

    url = pg.create_database()
    apply_migrations(url, [])
    settings = ServiceSettings(service_name="probe", port=0, env="test", database_url=url, keys_dir=env["keys"],
                               services_file=env["settings"].services_file, auth_issuer=env["settings"].auth_issuer)
    auth = env["client"]
    verifier = TokenVerifier(settings.auth_issuer, "aalai-platform",
                             JwksCache(lambda: auth.get("/.well-known/jwks.json").json()), SessionRevocations(env["kv"]))
    app = create_service(settings, title="Probe", routers=[router], verifier=verifier, kv=MemoryKV(),
                         authz=StaticAuthz({(admin, None): {"platform.probe.read"}}))
    return TestClient(app, raise_server_exceptions=False)


def test_mfa_token_gives_access_to_platform_route(env, pg):
    person = _person(env)
    sub = person["identity_id"]
    probe = _probe(env, pg, admin=sub)
    resp = probe.get("/v1/probe/platform", headers=person["auth"])  # signed in with a code alone
    assert (resp.status_code, _error(resp)) == (403, "mfa_required")

    secret = _with_totp(env, person)["secret"]
    _next_step(env)
    token = _mfa_token(env)
    assert probe.get("/v1/probe/platform", headers=_bearer(token)).status_code == 401  # no access token
    done = _mfa(env, token, "totp", _totp(env, secret))
    assert done.status_code == 200, done.text
    resp = probe.get("/v1/probe/platform", headers=_bearer(done.json()["access_token"]))
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sub": sub, "amr": ["otp", "totp", "mfa"]}
    resp = probe.get("/v1/probe/platform", headers=env["sign_in"](amr=MFA_AMR)["auth"])
    assert (resp.status_code, _error(resp)) == (403, "forbidden")  # MFA is no permission: the role decides


def _contains_code(haystack: str, code: str) -> bool:
    return re.search(rf"(?<![0-9]){code}(?![0-9])", haystack) is not None


def test_mfa_actions_audited(env, caplog):
    caplog.set_level(logging.DEBUG)
    c = env["client"]
    person = _person(env)
    sub = person["identity_id"]
    enrolled = _enroll(env, person["auth"])
    atr, secret = enrolled["authenticator_id"], enrolled["secret"]
    confirmed_with = _totp(env, secret)
    assert _confirm(env, person["auth"], confirmed_with).status_code == 200
    mfa = _mfa_session(env, person)["auth"]
    codes = _recovery_codes(env, mfa)
    _next_step(env)
    token = _mfa_token(env, headers=PHONE)
    wrong = _wrong(_totp(env, secret))
    assert _error(_mfa(env, token, "totp", wrong, headers=PHONE)) == "invalid_mfa_code"
    done = _mfa(env, token, "recovery_code", codes[0], headers=PHONE).json()
    assert _error(_mfa(env, "not-a-token", "recovery_code", codes[1], headers=PHONE)) == "invalid_mfa_token"
    assert c.delete(f"/v1/auth/authenticators/{atr}", headers=mfa).status_code == 204

    [first_code] = _rows(env, "select id from authenticators where code_hash = :h",
                         h=_recovery_hash(env, sub, codes[0]))
    assert _audits(env, "auth.totp.enrolled") == [(sub, "user", "authenticator", atr, "success", None, {})]
    assert _audits(env, "auth.totp.confirmed") == [(sub, "user", "authenticator", atr, "success", None, {})]
    assert _audits(env, "auth.totp.deleted") == [(sub, "user", "authenticator", atr, "success", None, {})]
    assert _audits(env, "auth.recovery_codes.generated") == [
        (sub, "user", "authenticator", first_code["id"], "success", None, {"count": 10})]
    failed = _audits(env, "auth.mfa.failed")
    assert is_valid_id(failed[0][3], "mfc")  # the challenge's own id, never the token
    assert failed == [
        (None, "anonymous", "mfa_challenge", failed[0][3], "denied", "invalid_mfa_code", {"method": "totp"}),
        (None, "anonymous", "mfa_challenge", None, "denied", "invalid_mfa_token", {"method": "recovery_code"})]
    assert _audits(env, "auth.mfa.succeeded") == [
        (sub, "user", "session", done["session_id"], "success", None, {"method": "recovery_code"})]
    assert _audits(env, "auth.login.succeeded") == [
        (sub, "user", "session", done["session_id"], "success", None, {"method": "otp"})]
    device_id = env["identity"].devices[done["device_token"]]["device_id"]
    phone = {"ip": CLIENT_IP, "user_agent": CLIENT_UA}
    assert _logins(env) == [
        {"identity_id": sub, "method": "otp", "result": "mfa_required", "reason": None, "device_id": None, **phone},
        {"identity_id": sub, "method": "totp", "result": "failure", "reason": "invalid_mfa_code",
         "device_id": None, **phone},
        {"identity_id": sub, "method": "otp", "result": "success", "reason": None, "device_id": device_id, **phone},
        {"identity_id": None, "method": "recovery_code", "result": "failure", "reason": "invalid_mfa_token",
         "device_id": None, **phone}]

    # No secret, code or token anywhere it could leak.
    outbox = json.dumps(_rows(env, "select type, subject, data from event_outbox"), default=str)
    logins = json.dumps(_rows(env, "select * from login_events"), default=str)
    secrets = [secret, enrolled["otpauth_uri"], token, done["refresh_token"], *codes,
               *(code.replace("-", "") for code in codes)]
    for where in (outbox, logins, caplog.text):
        for value in secrets:
            assert value not in where
        for code in (confirmed_with, wrong):
            assert not _contains_code(where, code)
    for record in _events(env, "audit.recorded"):
        assert record["resource_id"] is None or record["resource_id"][:4] in ("atr_", "mfc_", "otp_", "ses_")
        assert sub not in json.dumps(record["details"])
