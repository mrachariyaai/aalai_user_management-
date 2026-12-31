"""Account recovery, for a person who lost a second factor: through a second verified channel, or a recovery code."""
import hashlib
import hmac
import json
import logging
import re
import threading
import time

import jwt
import pyotp
import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_authentication.main import build_app
from aalai_common.access import AccessClass, StaticAuthz, access
from aalai_common.app import create_service
from aalai_common.config import ServiceSettings
from aalai_common.context import RequestContext
from aalai_common.keys import LocalKeyManager, blind_index
from aalai_common.kv import MemoryKV, RedisKV
from aalai_common.migrate import apply_migrations
from aalai_common.testing import TempRedis
from aalai_common.tokens import JwksCache, SessionRevocations, TokenVerifier
from soft_authenticator import SoftAuthenticator

EMAIL, MOBILE = "person@example.com", "+919876543210"
SPELLINGS = {EMAIL: " Person@Example.COM", MOBILE: "0091-98765-43210"}  # the same identifiers, typed otherwise
OTHER_EMAIL, OTHER_MOBILE = "other@example.com", "+919123456789"
NOBODY_EMAIL = "nobody@example.com"
CLIENT_IP, CLIENT_UA = "203.0.113.7", "TestPhone/1.0"
ATTACKER, OTHER_IP, THIRD_IP = "198.51.100.66", "198.51.100.77", "198.51.100.88"
PHONE = {"X-Forwarded-For": CLIENT_IP, "User-Agent": CLIENT_UA}
TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}
LOGIN_FIELDS = "identity_id, method, result, reason, device_id, ip, user_agent"
RP_ID, ORIGIN = "localhost", "http://localhost:3100"
MFA_AMR = ("otp", "totp", "mfa")
NOT_A_CODE = "AAAAA-AAAAA"  # a recovery code in form, but nobody's
STEP, HOUR = 30, 3600


@pytest.fixture(autouse=True)
def early_clock(env):
    """The app's clock 1 s into a TOTP step ten steps ago (as in test_mfa).

    A test then has whole steps to use before it moves the clock on, and the access tokens minted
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


def _security(env, kind: str) -> list[tuple]:
    """The ``security.detected`` events of ``kind``: their subjects and data."""
    rows = _rows(env, "select subject, data from event_outbox where type = 'security.detected' order by seq")
    return [(r["subject"], r["data"]) for r in rows if r["data"]["kind"] == kind]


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


def _at_hour_start(env) -> None:
    """On to 1 s into the next hour by the app's clock: a limit window to itself.

    Only public routes are called after it: an access token minted ahead of the real clock is refused.
    """
    _later(env, HOUR - env["clock"]() % HOUR + 1)


def _channel(destination: str) -> str:
    return "email" if "@" in destination else "mobile"


def _master(env) -> LocalKeyManager:
    return LocalKeyManager.load_or_create(env["settings"].master_key_path)


def _person(env, *identifiers: str) -> dict:
    """A person holding ``identifiers`` (registered with the first), and a session of theirs from a code alone."""
    first, *more = identifiers or (EMAIL,)
    identity = env["identity"]
    sub = identity.create_identity("user", {"type": _channel(first), "value": first})["id"]
    for value in more:
        identity.add_identifier(sub, _channel(value), value)
    return env["sign_in"](sub)


def _totp(env, secret: str, steps: int = 0) -> str:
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


def _codes_left(env, identity_id: str) -> int:
    return _rows(env, "select count(*) as n from authenticators where identity_id = :i and type = 'recovery_code'"
                      " and revoked_at is null", i=identity_id)[0]["n"]


def _send(env, destination: str, purpose: str = "signin", *, client=None, ip=None, **body):
    return (client or env["client"]).post(
        "/v1/auth/otp/send", headers={"X-Forwarded-For": ip} if ip else {},
        json={"channel": _channel(destination), "destination": destination, "purpose": purpose, **body})


def _inbox(env, destination: str, client=None) -> list[dict]:
    resp = (client or env["client"]).post("/v1/auth/dev/inbox", json={"destination": destination})
    assert resp.status_code == 200, resp.text
    return resp.json()["codes"]


def _mfa_token(env, destination: str = EMAIL, *, client=None, headers=None, **body) -> str:
    """The first channel proved: a code sent to ``destination`` and verified, for someone with TOTP on."""
    c = client or env["client"]
    sent = _send(env, destination, client=c)
    assert sent.status_code == 202, sent.text
    code = _inbox(env, destination, c)[0]["code"]
    resp = c.post("/v1/auth/otp/verify", headers=headers or {},
                  json={"otp_id": sent.json()["otp_id"], "code": code, **body})
    assert resp.status_code == 200 and resp.json()["status"] == "mfa_required", resp.text
    return resp.json()["mfa_token"]


def _mfa_key(token: str) -> str:
    return "mfa:" + hashlib.sha256(token.encode()).hexdigest()


def _mfa(env, token: str, method: str, code: str):
    return env["client"].post("/v1/auth/mfa/verify", json={"mfa_token": token, "method": method, "code": code})


def _recovery_otp(env, token: str, destination: str, *, client=None, ip=None) -> tuple[str, str]:
    """A code for ``recovery`` sent with the MFA token to ``destination``: its id, and the code as received."""
    resp = _send(env, destination, "recovery", mfa_token=token, client=client, ip=ip)
    assert resp.status_code == 202, resp.text
    newest = _inbox(env, destination, client)[0]
    assert newest["purpose"] == "recovery"
    return resp.json()["otp_id"], newest["code"]


def _recover(env, body: dict, *, client=None, ip=None, headers=None):
    headers = {**(headers or {}), **({"X-Forwarded-For": ip} if ip else {})}
    return (client or env["client"]).post("/v1/auth/recovery/verify", headers=headers, json=body)


def _by_channel(env, token: str, otp_id: str, code: str, *, client=None, ip=None, headers=None, **body):
    """Recovery through a second channel: the MFA token of the first, and a code sent for ``recovery``."""
    return _recover(env, {"mfa_token": token, "otp_id": otp_id, "code": code, **body},
                    client=client, ip=ip, headers=headers)


def _by_code(env, identifier: str, code: str, *, client=None, ip=None, headers=None, **body):
    """Recovery with a recovery code and an identifier of the account."""
    return _recover(env, {"identifier": {"type": _channel(identifier), "value": identifier}, "recovery_code": code,
                          **body}, client=client, ip=ip, headers=headers)


# Through a second channel


def test_recovery_via_second_channel_revokes_all_sessions_and_raises_security_event(env):
    c, kv = env["client"], env["kv"]
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    secret = _with_totp(env, person)["secret"]
    shop = env["identity"].add_client(name="Asha's Bakery")
    before = [person, env["sign_in"](sub, amr=MFA_AMR), env["sign_in"](sub, client_id=shop["client_id"])]
    someone = _person(env, OTHER_EMAIL)
    _next_step(env)

    # The first channel: a code to the email address, which asks for the TOTP they lost. The second: a
    # code for recovery, bound to that step, to their mobile number, in any of its spellings.
    token = _mfa_token(env)
    otp_id, code = _recovery_otp(env, token, SPELLINGS[MOBILE])
    resp = _by_channel(env, token, otp_id, code)
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    done = resp.json()
    assert set(done) == TOKEN_FIELDS | {"device_token"}
    claims = _claims(done["access_token"])
    assert (claims["sub"], claims["sid"], claims["amr"]) == (sub, done["session_id"], ["recovery"])

    # Every session of theirs from before is signed out, in the store every service checks as well.
    revocations = SessionRevocations(kv)
    rows = _rows(env, "select id, revoked_at is not null as revoked, revoke_reason from sessions"
                      " where identity_id = :i", i=sub)
    assert {r["id"]: (r["revoked"], r["revoke_reason"]) for r in rows} == {
        **{s["session_id"]: (True, "account_recovery") for s in before}, done["session_id"]: (False, None)}
    assert [revocations.is_revoked(s["session_id"]) for s in before] == [True] * 3
    assert not revocations.is_revoked(done["session_id"])
    for s in before:
        assert c.get("/v1/auth/sessions", headers=s["auth"]).status_code == 401
        assert c.post("/v1/auth/token", json={"refresh_token": s["refresh_token"]}).status_code == 401
    mine = c.get("/v1/auth/sessions", headers=_bearer(done["access_token"]))
    assert [s["id"] for s in mine.json()] == [done["session_id"]]
    assert c.get("/v1/auth/sessions", headers=someone["auth"]).status_code == 200  # nobody else's
    assert sorted((e["session_id"], e["reason"]) for e in _events(env, "session.revoked")) == sorted(
        (s["session_id"], "account_recovery") for s in before)

    # The alarm is raised once, high. It names nobody: the audit record says whose.
    assert _security(env, "account_recovered") == [(None, {"kind": "account_recovered", "severity": "high"})]

    # No TOTP was asked for, and it is still there: recovery restores sign-in and changes no factor. The
    # MFA token and the code are spent.
    assert _rows(env, "select count(*) as n from authenticators where type = 'totp' and confirmed_at is not null"
                      " and revoked_at is null") == [{"n": 1}]
    assert _error(_mfa(env, token, "totp", _totp(env, secret))) == "invalid_mfa_token"
    assert _error(_by_channel(env, token, otp_id, code)) == "recovery_failed"
    assert len(_rows(env, "select 1 from sessions where identity_id = :i and revoked_at is null", i=sub)) == 1


def _register_passkey(env, auth: dict, authenticator: SoftAuthenticator):
    options = env["client"].post("/v1/auth/passkeys/register/options", headers=auth)
    assert options.status_code == 200, options.text
    return env["client"].post("/v1/auth/passkeys/register/verify", headers=auth,
                              json={"credential": authenticator.create(options.json())})


def test_lost_passkey_person_recovers_by_second_channel_and_replaces_the_passkey(env):
    """Their only second factor was a passkey, on the phone they lost. A code to one identifier signs
    them in with one factor, which manages no factor; its recovery-only MFA token and a code to their
    other identifier recover the account, and the recovered session replaces the passkey."""
    c = env["client"]
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    resp = _register_passkey(env, person["auth"], SoftAuthenticator(RP_ID, ORIGIN))
    assert resp.status_code == 201, resp.text
    lost = resp.json()["authenticator_id"]
    _next_step(env)

    sent = _send(env, EMAIL)
    resp = c.post("/v1/auth/otp/verify", json={"otp_id": sent.json()["otp_id"], "code": _inbox(env, EMAIL)[0]["code"]})
    assert resp.status_code == 200, resp.text
    one = resp.json()
    assert one["methods"] == ["recovery"]
    for method, path in (("DELETE", f"/v1/auth/authenticators/{lost}"), ("POST", "/v1/auth/passkeys/register/options")):
        refused = c.request(method, path, headers=_bearer(one["access_token"]))
        assert (refused.status_code, _error(refused)) == (403, "mfa_required"), path

    otp_id, code = _recovery_otp(env, one["mfa_token"], SPELLINGS[MOBILE])
    resp = _by_channel(env, one["mfa_token"], otp_id, code)
    assert resp.status_code == 200, resp.text
    recovered = _bearer(resp.json()["access_token"])
    assert _claims(resp.json()["access_token"])["amr"] == ["recovery"]
    assert _security(env, "account_recovered") == [(None, {"kind": "account_recovered", "severity": "high"})]
    assert c.get("/v1/auth/sessions", headers=_bearer(one["access_token"])).status_code == 401  # signed out
    assert _error(_by_channel(env, one["mfa_token"], otp_id, code)) == "recovery_failed"  # used up

    assert c.delete(f"/v1/auth/authenticators/{lost}", headers=recovered).status_code == 204
    replacement = SoftAuthenticator(RP_ID, ORIGIN)
    resp = _register_passkey(env, recovered, replacement)
    assert resp.status_code == 201, resp.text
    held = _rows(env, "select id from authenticators where type = 'passkey' and revoked_at is null")
    assert held == [{"id": resp.json()["authenticator_id"]}]
    options = c.post("/v1/auth/passkeys/login/options").json()
    resp = c.post("/v1/auth/passkeys/login/verify",
                  json={"challenge_id": options["challenge_id"], "credential": replacement.get(options["options"])})
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["sub"] == sub


def test_second_channel_must_differ_from_first_factor(env):
    kv = env["kv"]
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    _with_totp(env, person)
    _person(env, OTHER_EMAIL, OTHER_MOBILE)
    _next_step(env)
    token = _mfa_token(env)

    # The MFA token's record names the first factor by its blind index, never in clear.
    raw = kv.get(_mfa_key(token))
    assert json.loads(raw)["first_factor"] == blind_index(_master(env).derive("authentication:otp-index:v1"),
                                                          f"email:{EMAIL}")
    assert EMAIL not in raw

    # A recovery code can be sent to any destination, and the answer is the same: whose it is, is not told.
    _next_step(env)  # past the resend wait for the email address
    sends = {destination: _send(env, destination, "recovery", mfa_token=token)
             for destination in (SPELLINGS[EMAIL], MOBILE, OTHER_MOBILE, NOBODY_EMAIL)}

    def seen(resp) -> tuple:
        body = resp.json()
        return resp.status_code, tuple(sorted(body)), body["expires_in"], body["resend_after"], \
            tuple(sorted((k, v) for k, v in resp.headers.items() if k not in ("x-request-id", "content-length")))

    assert {seen(resp) for resp in sends.values()} == {seen(sends[MOBILE])}
    assert sends[MOBILE].status_code == 202

    # The first channel again, in any spelling, is one channel: it never passes the lost TOTP. Nor does
    # someone else's identifier, or nobody's.
    for destination in (EMAIL, OTHER_MOBILE, NOBODY_EMAIL):
        code = _inbox(env, destination)[0]["code"]
        sent = sends[SPELLINGS[EMAIL] if destination == EMAIL else destination]
        resp = _by_channel(env, token, sent.json()["otp_id"], code)
        assert (resp.status_code, _error(resp)) == (401, "recovery_failed"), destination
    assert _rows(env, "select count(*) as n from sessions where 'recovery' = any(amr)") == [{"n": 0}]

    # Another verified identifier of the same person does: the token was not spent by the failures.
    resp = _by_channel(env, token, sends[MOBILE].json()["otp_id"], _inbox(env, MOBILE)[0]["code"])
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["sub"] == sub

    # Someone who signs in with the mobile number recovers through the email address, the other way round.
    _next_step(env)
    token = _mfa_token(env, MOBILE)
    _next_step(env)
    otp_id, code = _recovery_otp(env, token, MOBILE)
    assert _error(_by_channel(env, token, otp_id, code)) == "recovery_failed"
    otp_id, code = _recovery_otp(env, token, EMAIL)
    assert _by_channel(env, token, otp_id, code).status_code == 200


def test_second_channel_needs_a_valid_mfa_token(env):
    person = _person(env, EMAIL, MOBILE)
    secret = _with_totp(env, person)["secret"]
    _next_step(env)

    # A code is sent for recovery only with an MFA token, and an MFA token only for recovery.
    token = _mfa_token(env)
    for purpose, body in (("recovery", {}), ("recovery", {"mfa_token": None}), ("signin", {"mfa_token": token}),
                          ("add_identifier", {"mfa_token": token})):
        resp = _send(env, MOBILE, purpose, **body)
        assert (resp.status_code, _error(resp)) == (422, "validation_failed"), (purpose, body)
    for wrong in ("not-a-token", "", "x" * 600):
        resp = _send(env, MOBILE, "recovery", mfa_token=wrong)
        assert (resp.status_code, _error(resp)) == (401, "recovery_failed"), wrong
    assert _inbox(env, MOBILE) == []  # nothing was sent

    # A recovery code works only with the MFA token it was sent with: not another sign-in's of the same
    # person, and no code sent for signing in works with it.
    otp_id, code = _recovery_otp(env, token, MOBILE)
    _next_step(env)
    other_token = _mfa_token(env)
    assert _error(_by_channel(env, other_token, otp_id, code)) == "recovery_failed"
    signin = _send(env, MOBILE).json()["otp_id"]
    assert _error(_by_channel(env, token, signin, _inbox(env, MOBILE)[0]["code"])) == "recovery_failed"

    # Nor from a device other than the sign-in's.
    assert _error(_by_channel(env, token, otp_id, code, device={"name": "Elsewhere"})) == "recovery_failed"

    # A token whose step is over does nothing: completed with the TOTP, or expired.
    _next_step(env)
    assert _mfa(env, other_token, "totp", _totp(env, secret)).status_code == 200
    _next_step(env)
    resp = _send(env, MOBILE, "recovery", mfa_token=other_token)  # nor can a code be sent with it any more
    assert (resp.status_code, _error(resp)) == (401, "recovery_failed")
    _later(env, 300 - 3 * 31)  # 300 s since the first token was given
    assert _error(_by_channel(env, token, otp_id, code)) == "recovery_failed"
    assert _rows(env, "select count(*) as n from sessions where 'recovery' = any(amr)") == [{"n": 0}]


# With a recovery code


def test_recovery_via_recovery_code_consumes_it(env):
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)
    other = _person(env, OTHER_EMAIL)
    theirs = _recovery_codes(env, other["auth"])

    # Any identifier of theirs, in any spelling, with a code typed in any case and spacing.
    resp = _by_code(env, SPELLINGS[MOBILE], f"  {codes[0].lower()} ")
    assert resp.status_code == 200, resp.text
    done = resp.json()
    claims = _claims(done["access_token"])
    assert (claims["sub"], claims["amr"]) == (sub, ["recovery"])
    [spent] = _rows(env, "select revoked_at is not null as spent, last_used_at is not null as used"
                         " from authenticators where code_hash = :h", h=_recovery_hash(env, sub, codes[0]))
    assert spent == {"spent": True, "used": True}
    assert _codes_left(env, sub) == 9
    assert _rows(env, "select revoke_reason from sessions where id = :id", id=person["session_id"]) == [
        {"revoke_reason": "account_recovery"}]
    assert _security(env, "account_recovered") == [(None, {"kind": "account_recovered", "severity": "high"})]

    # It works once. Nobody else's code recovers this account, nor this one's another; none is spent.
    for identifier, code in ((EMAIL, codes[0]), (EMAIL, theirs[0]), (OTHER_EMAIL, codes[1])):
        assert _error(_by_code(env, identifier, code)) == "recovery_failed", (identifier, code)
    assert (_codes_left(env, sub), _codes_left(env, other["identity_id"])) == (9, 10)

    # Another of their codes recovers again, and signs out the session the first recovery began.
    again = _by_code(env, SPELLINGS[EMAIL], codes[1].replace("-", " "))
    assert again.status_code == 200, again.text
    assert _rows(env, "select revoke_reason from sessions where id = :id", id=done["session_id"]) == [
        {"revoke_reason": "account_recovery"}]
    assert _codes_left(env, sub) == 8


def test_recovery_code_dummy_compare_for_unknown_identifiers(env, monkeypatch):
    person = _person(env, EMAIL)
    codes = _recovery_codes(env, person["auth"])
    compared, holds = [], env["app"].state.recovery_codes.holds

    def spy(conn, identity_id, code):
        compared.append(identity_id)
        return holds(conn, identity_id, code)

    monkeypatch.setattr(env["app"].state.recovery_codes, "holds", spy)
    suspended = _person(env, OTHER_EMAIL)["identity_id"]
    env["identity"].identities[suspended]["status"] = "suspended"
    for identifier in (NOBODY_EMAIL, OTHER_MOBILE, OTHER_EMAIL, EMAIL):
        assert _error(_by_code(env, identifier, codes[0] if identifier != EMAIL else NOT_A_CODE)) == "recovery_failed"
    # A code is compared all the same for nobody (nor for an account that cannot sign in): no one's codes.
    assert compared[:3] == [compared[0]] * 3 and compared[0] not in (person["identity_id"], suspended)
    assert compared[3] == person["identity_id"]
    assert _codes_left(env, person["identity_id"]) == 10


# Failures and limits


def _seen(resp) -> tuple:
    """All a caller sees of an answer: its status, headers and body, byte for byte."""
    return resp.status_code, sorted(resp.headers.items()), resp.content


def test_recovery_failures_are_uniform_and_rate_limited(env):
    kv = env["kv"]
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)
    other = _person(env, OTHER_EMAIL, OTHER_MOBILE)
    theirs = _recovery_codes(env, other["auth"])
    _at_hour_start(env)
    assert _by_code(env, EMAIL, codes[0]).status_code == 200  # spent from now on
    token = _mfa_token(env)
    _next_step(env)  # past the resend wait for the email address
    same = _recovery_otp(env, token, EMAIL)
    otp_id, code = _recovery_otp(env, token, MOBILE)
    foreign = _recovery_otp(env, token, OTHER_MOBILE)
    nobodys = _recovery_otp(env, token, NOBODY_EMAIL)

    # Every failure looks the same, byte for byte, whatever it was (one client IP each: no limit is reached).
    one = {"X-Request-ID": "recovery-test"}
    tries = {
        "unknown email": lambda h: _by_code(env, NOBODY_EMAIL, codes[1], headers=h),
        "unknown mobile": lambda h: _by_code(env, "+919000000001", codes[1], headers=h),
        "wrong code": lambda h: _by_code(env, EMAIL, NOT_A_CODE, headers=h),
        "used code": lambda h: _by_code(env, EMAIL, codes[0], headers=h),
        "someone else's code": lambda h: _by_code(env, EMAIL, theirs[0], headers=h),
        "not a code": lambda h: _by_code(env, EMAIL, "123", headers=h),
        "wrong MFA token": lambda h: _by_channel(env, "not-a-token", otp_id, code, headers=h),
        "wrong code sent": lambda h: _by_channel(env, token, otp_id, _wrong(code), headers=h),
        "unknown OTP": lambda h: _by_channel(env, token, "otp_x", code, headers=h),
        "the first channel": lambda h: _by_channel(env, token, *same, headers=h),
        "someone else's identifier": lambda h: _by_channel(env, token, *foreign, headers=h),
        "nobody's identifier": lambda h: _by_channel(env, token, *nobodys, headers=h),
    }
    seen = {what: _seen(attempt({**one, "X-Forwarded-For": f"192.0.2.{n + 1}"}))
            for n, (what, attempt) in enumerate(tries.items())}
    _later(env, 300 - 31)  # the MFA token has expired; the code sent with it has not
    seen["expired MFA token"] = _seen(_by_channel(env, token, otp_id, code,
                                                  headers={**one, "X-Forwarded-For": "192.0.2.99"}))
    first = seen["unknown email"]
    assert first[0] == 401 and json.loads(first[2]) == {"error": {
        "code": "recovery_failed", "message": "The account could not be recovered with these details",
        "details": {}, "request_id": "recovery-test"}}
    assert {what: s == first for what, s in seen.items()} == {what: True for what in seen}
    assert _codes_left(env, sub) == 9 and _codes_left(env, other["identity_id"]) == 10
    # The failures for their email address, from every IP, raised the alarm once; it locks nothing.
    assert _security(env, "recovery_failures") == [(None, {"kind": "recovery_failures", "severity": "medium"})]

    _at_hour_start(env)
    # Five failures for one identifier from one client IP: then that IP may not try it for an hour, in any
    # spelling, not even with a right code. Nothing is compared or spent.
    for _ in range(5):
        assert _error(_by_code(env, EMAIL, NOT_A_CODE, ip=ATTACKER)) == "recovery_failed"
    resp = _by_code(env, EMAIL, codes[2], ip=ATTACKER)
    assert (resp.status_code, _error(resp)) == (429, "recovery_locked")
    assert resp.headers["retry-after"] == "3600"
    resp = _by_code(env, SPELLINGS[EMAIL], codes[2], ip=ATTACKER)
    assert (resp.status_code, _error(resp)) == (429, "recovery_locked")
    assert _codes_left(env, sub) == 9
    # The same for an identifier nobody holds: a lock tells as little as a failure.
    for _ in range(5):
        assert _error(_by_code(env, NOBODY_EMAIL, NOT_A_CODE, ip=THIRD_IP)) == "recovery_failed"
    assert _error(_by_code(env, NOBODY_EMAIL, NOT_A_CODE, ip=THIRD_IP)) == "recovery_locked"
    # The lock is for that identifier from that IP, which may still try another; and nobody can lock someone
    # else out of recovery: the owner, from their own IP, recovers at once.
    assert _by_code(env, MOBILE, codes[2], ip=ATTACKER).status_code == 200
    assert _by_code(env, EMAIL, codes[3], ip=CLIENT_IP).status_code == 200
    # The identifier's failures from every IP raise the alarm, once an hour: their email's, and nobody's.
    assert len(_security(env, "recovery_failures")) == 3

    # Ten failures from one client IP, over any identifiers, known or not: that IP may not recover any
    # account for an hour, by either form.
    for n in range(10):
        assert _error(_by_code(env, f"guess{n}@example.com", NOT_A_CODE, ip=OTHER_IP)) == "recovery_failed"
    for resp in (_by_code(env, OTHER_EMAIL, theirs[1], ip=OTHER_IP),
                 _by_channel(env, "not-a-token", otp_id, code, ip=OTHER_IP)):
        assert (resp.status_code, _error(resp)) == (429, "recovery_locked")
        assert 0 < int(resp.headers["retry-after"]) <= 3600
    assert _codes_left(env, other["identity_id"]) == 10

    # An hour on, both locks are over.
    _later(env, HOUR)
    assert _by_code(env, EMAIL, codes[4], ip=ATTACKER).status_code == 200
    assert _by_code(env, OTHER_EMAIL, theirs[1], ip=OTHER_IP).status_code == 200

    # The KV keys every count and lock by blind indexes: no identifier or IP is in it in clear.
    stored = json.dumps(sorted(kv._d.items()), default=str)
    assert any(key.startswith("recovery") for key in kv._d)
    for value in (EMAIL, MOBILE, OTHER_EMAIL, NOBODY_EMAIL, "guess0@example.com", "9876543210", ATTACKER, OTHER_IP,
                  THIRD_IP, CLIENT_IP, "192.0.2.1"):
        assert value not in stored, value


def test_recovered_session_has_no_mfa_amr(env, pg):
    c = env["client"]
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)
    probe = _probe(env, pg, admin=sub)

    def no_mfa(resp) -> None:
        assert resp.status_code == 200, resp.text
        done = resp.json()
        assert _claims(done["access_token"])["amr"] == ["recovery"]
        assert _rows(env, "select amr from sessions where id = :id", id=done["session_id"]) == [{"amr": ["recovery"]}]
        # A PLATFORM route still needs MFA: recovery proved no second factor.
        refused = probe.get("/v1/probe/platform", headers=_bearer(done["access_token"]))
        assert (refused.status_code, _error(refused)) == (403, "mfa_required")
        # Nor does a refresh add one.
        refreshed = c.post("/v1/auth/token", json={"refresh_token": done["refresh_token"]})
        assert refreshed.status_code == 200, refreshed.text
        assert _claims(refreshed.json()["access_token"])["amr"] == ["recovery"]

    no_mfa(_by_code(env, EMAIL, codes[0]))  # checked first: recovering again signs this one out
    token = _mfa_token(env)
    no_mfa(_by_channel(env, token, *_recovery_otp(env, token, MOBILE)))


def test_recovery_session_can_replace_lost_totp(env):
    c = env["client"]
    person = _person(env, EMAIL)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    lost = _with_totp(env, person)
    resp = _by_code(env, EMAIL, codes[0])
    assert resp.status_code == 200, resp.text
    auth = _bearer(resp.json()["access_token"])

    # With the recovery session alone, the lost TOTP goes, a new one comes, the recovery codes are made
    # anew and a passkey is registered; each is a change that needs more than one factor here.
    assert c.delete(f"/v1/auth/authenticators/{lost['authenticator_id']}", headers=auth).status_code == 204
    found = _enroll(env, auth)
    assert _confirm(env, auth, _totp(env, found["secret"])).status_code == 200
    fresh = _recovery_codes(env, auth)
    options = c.post("/v1/auth/passkeys/register/options", headers=auth)
    assert options.status_code == 200, options.text
    resp = c.post("/v1/auth/passkeys/register/verify", headers=auth,
                  json={"credential": SoftAuthenticator(RP_ID, ORIGIN).create(options.json())})
    assert resp.status_code == 201, resp.text
    assert c.delete(f"/v1/auth/authenticators/{resp.json()['authenticator_id']}", headers=auth).status_code == 204
    assert _codes_left(env, sub) == 10 and fresh[0] not in codes

    # The new TOTP is their second factor from now on; the lost one does nothing.
    _next_step(env)
    token = _mfa_token(env)
    assert _error(_mfa(env, token, "totp", _totp(env, lost["secret"]))) == "invalid_mfa_code"
    assert _mfa(env, token, "totp", _totp(env, found["secret"])).status_code == 200

    # A one-factor session of theirs may change none of it, as before.
    one = env["sign_in"](sub)["auth"]
    for method, path in (("POST", "/v1/auth/totp/enroll"), ("POST", "/v1/auth/recovery-codes"),
                         ("DELETE", f"/v1/auth/authenticators/{found['authenticator_id']}")):
        refused = c.request(method, path, headers=one)
        assert (refused.status_code, _error(refused)) == (403, "mfa_required"), path


def test_recovery_session_is_fresh_only_as_long_as_any_session(env):
    """Before a second factor is held, a recovery session adds one as any session does: within 600 s."""
    c = env["client"]
    person = _person(env, EMAIL)
    codes = _recovery_codes(env, person["auth"])
    env["clock"].offset = -700  # then on 601 s: an access token minted then is good by the real clock
    resp = _by_code(env, EMAIL, codes[0])
    assert resp.status_code == 200, resp.text
    _later(env, 601)
    refreshed = c.post("/v1/auth/token", json={"refresh_token": resp.json()["refresh_token"]})
    stale = _bearer(refreshed.json()["access_token"])
    refused = c.post("/v1/auth/totp/enroll", headers=stale)
    assert (refused.status_code, _error(refused)) == (403, "reauthentication_required")
    assert c.post("/v1/auth/totp/enroll", headers=env["sign_in"](person["identity_id"], amr=("recovery",))["auth"]
                  ).status_code == 201


# Concurrency


class GatedKV:
    """Holds every recovery's read of its client IP's lock until all the racers have read it."""

    LOCK = re.compile(r"recovery-ip:[0-9a-f]{64}:lock")

    def __init__(self, inner):
        self.inner = inner
        self.barrier: threading.Barrier | None = None

    def get(self, key):
        value = self.inner.get(key)
        if self.barrier is not None and self.LOCK.fullmatch(key):
            self.barrier.wait(10)
        return value

    def __getattr__(self, name):
        return getattr(self.inner, name)


@pytest.fixture(params=["memory", "redis"])
def race(request, env, tmp_path):
    """The app on the in-memory KV, or on a private redis-server, with every recovery's lock read gated."""
    server = TempRedis.start(tmp_path / "redis") if request.param == "redis" else None
    kv = GatedKV(RedisKV(server.url, prefix="aalai:authentication:") if server else MemoryKV())
    app = build_app(env["settings"], kv=kv, clock=env["clock"], identity=env["identity"])
    yield kv, app
    app.state.db.dispose()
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


def test_recovery_code_single_use_under_race(env, race):
    kv, app = race
    racers = 10
    person = _person(env, EMAIL)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)

    # Racers with one right code: one recovery, one session; the code is spent once.
    results = _race(kv, app, [lambda c: _by_code(env, EMAIL, codes[0], client=c)] * racers)
    assert sorted(r.status_code for r in results) == [200] + [401] * (racers - 1), [r.text for r in results]
    assert {_error(r) for r in results if r.status_code == 401} == {"recovery_failed"}
    assert _codes_left(env, sub) == 9
    assert _rows(env, "select count(*) as n from sessions where identity_id = :i and 'recovery' = any(amr)",
                 i=sub) == [{"n": 1}]
    assert len(_security(env, "account_recovered")) == 1
    [winner] = [r.json() for r in results if r.status_code == 200]
    assert _rows(env, "select id from sessions where identity_id = :i and revoked_at is null", i=sub) == [
        {"id": winner["session_id"]}]


# Outages


def test_recovery_kv_down_is_503(env, monkeypatch):
    kv = env["kv"]
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)
    _next_step(env)
    token = _mfa_token(env)
    otp_id, code = _recovery_otp(env, token, MOBILE)
    sessions = "select id, revoked_at, amr from sessions order by id"
    before = _rows(env, sessions)

    for down in ("reads_down", "writes_down"):
        setattr(kv, down, True)
        for what, resp in (("right code", _by_code(env, EMAIL, codes[0])),
                           ("wrong code", _by_code(env, EMAIL, NOT_A_CODE)),
                           ("second channel", _by_channel(env, token, otp_id, code)),
                           ("send", _send(env, OTHER_EMAIL, "recovery", mfa_token=token))):
            assert resp.status_code == 503, (down, what, resp.text)
        setattr(kv, down, False)
    assert _rows(env, sessions) == before and _codes_left(env, sub) == 10

    # A failure it cannot count, or a lock it cannot read, is never skipped.
    get, incr, put = kv.get, kv.incr, kv.set

    def unreachable(*args):
        raise ConnectionError("key-value store unreachable (test)")

    monkeypatch.setattr(kv, "incr", lambda key, ttl_s=None: (unreachable if key.startswith("recovery")
                                                              else incr)(key, ttl_s))
    for resp in (_by_code(env, EMAIL, NOT_A_CODE), _by_channel(env, token, otp_id, _wrong(code))):
        assert (resp.status_code, _error(resp)) == (503, "recovery_store_unavailable")
    monkeypatch.setattr(kv, "incr", incr)
    monkeypatch.setattr(kv, "get", lambda key: (unreachable if key.startswith("recovery") and key.endswith(":lock")
                                                else get)(key))
    for resp in (_by_code(env, EMAIL, codes[0]), _by_channel(env, token, otp_id, code)):
        assert (resp.status_code, _error(resp)) == (503, "recovery_store_unavailable")
    monkeypatch.setattr(kv, "get", get)

    # The sessions it signs out are written first to the store every service checks: if they cannot be,
    # nothing is done, and no code is spent.
    monkeypatch.setattr(kv, "set", lambda key, value, ttl_s=None: (unreachable if key.startswith("auth:rev:")
                                                                    else put)(key, value, ttl_s))
    for resp in (_by_code(env, EMAIL, codes[0]), _by_channel(env, token, otp_id, code)):
        assert (resp.status_code, _error(resp)) == (503, "session_store_unavailable")
    monkeypatch.setattr(kv, "set", put)
    assert _rows(env, sessions) == before and _codes_left(env, sub) == 10

    # Once it is back, the same code recovers.
    assert _by_code(env, EMAIL, codes[0]).status_code == 200
    assert _codes_left(env, sub) == 9


# The records kept


def _contains_code(haystack: str, code: str) -> bool:
    return re.search(rf"(?<![0-9]){code}(?![0-9])", haystack) is not None


def test_recovery_audited(env, caplog):
    caplog.set_level(logging.DEBUG)
    person = _person(env, EMAIL, MOBILE)
    sub = person["identity_id"]
    codes = _recovery_codes(env, person["auth"])
    _with_totp(env, person)
    _next_step(env)
    by_code = _by_code(env, SPELLINGS[EMAIL], codes[0], headers=PHONE).json()
    assert _error(_by_code(env, NOBODY_EMAIL, codes[1], headers=PHONE)) == "recovery_failed"
    token = _mfa_token(env, headers=PHONE)
    otp_id, code = _recovery_otp(env, token, MOBILE)
    wrong = _wrong(code)
    assert _error(_by_channel(env, token, otp_id, wrong, headers=PHONE)) == "recovery_failed"
    by_channel = _by_channel(env, token, otp_id, code, headers=PHONE).json()

    # Success is the person's, on the session it began; failure is nobody's, and says only how it was tried.
    assert _audits(env, "auth.recovery.succeeded") == [
        (sub, "user", "session", by_code["session_id"], "success", None, {"method": "recovery_code"}),
        (sub, "user", "session", by_channel["session_id"], "success", None, {"method": "second_channel"})]
    assert _audits(env, "auth.recovery.failed") == [
        (None, "anonymous", None, None, "denied", "recovery_failed", {"method": "recovery_code"}),
        (None, "anonymous", None, None, "denied", "recovery_failed", {"method": "second_channel"})]
    assert _audits(env, "auth.session.revoked") == [
        (sub, "user", "session", person["session_id"], "success", None, {"reason": "account_recovery"}),
        (sub, "user", "session", by_code["session_id"], "success", None, {"reason": "account_recovery"})]
    assert _audits(env, "auth.login.succeeded") == []  # a recovery is not an ordinary sign-in
    devices = env["identity"].devices
    phone = {"ip": CLIENT_IP, "user_agent": CLIENT_UA}
    assert _logins(env) == [
        {"identity_id": sub, "method": "recovery_code", "result": "success", "reason": None,
         "device_id": devices[by_code["device_token"]]["device_id"], **phone},
        {"identity_id": None, "method": "recovery_code", "result": "failure", "reason": "recovery_failed",
         "device_id": None, **phone},
        {"identity_id": sub, "method": "otp", "result": "mfa_required", "reason": None, "device_id": None, **phone},
        {"identity_id": None, "method": "second_channel", "result": "failure", "reason": "recovery_failed",
         "device_id": None, **phone},
        {"identity_id": sub, "method": "second_channel", "result": "success", "reason": None,
         "device_id": devices[by_channel["device_token"]]["device_id"], **phone}]

    # No identifier, code, token or IP anywhere it could leak.
    outbox = json.dumps(_rows(env, "select type, subject, data from event_outbox"), default=str)
    logins = json.dumps(_rows(env, "select * from login_events"), default=str)
    secrets = [token, by_code["refresh_token"], by_channel["refresh_token"], *codes,
               *(c.replace("-", "") for c in codes), EMAIL, MOBILE, NOBODY_EMAIL, *SPELLINGS.values(), "9876543210"]
    for where in (outbox, logins, caplog.text):
        for value in secrets:
            assert value not in where, value
        for value in (code, wrong):
            assert not _contains_code(where, value)
    for record in _events(env, "audit.recorded"):
        assert record["resource_id"] is None or record["resource_id"][:4] in ("atr_", "mfc_", "otp_", "ses_")
        assert not any(value in json.dumps(record["details"]) for value in (sub, CLIENT_IP, CLIENT_UA))


# PLATFORM routes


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
