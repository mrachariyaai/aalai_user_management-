"""OTP sign-in, registration and adding identifiers."""
import hashlib
import json
import logging
import re
import threading
import time

import jwt
import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_authentication.main import build_app
from aalai_authentication.senders import DevInboxSender
from aalai_common.ids import is_valid_id, new_id
from aalai_common.keys import FieldCipher
from aalai_common.kv import MemoryKV, RedisKV
from aalai_common.testing import TempRedis
from fake_identity import FakeIdentity

MOBILES = ["+91 98765 43210", "09876543210", "9876543210", "0091-98765-43210"]  # one number, four spellings
TRUNK_ZERO = ["+91 (0) 98765 43210", "+91-0-9876543210"]  # and the same number with its trunk 0
EMAILS = ["User@Example.COM ", "user@example.com"]  # one address
CLIENT_IP, CLIENT_UA = "203.0.113.7", "TestPhone/1.0"
ATTACKER, OTHER_IP = "198.51.100.66", "198.51.100.77"
PHONE = {"X-Forwarded-For": CLIENT_IP, "User-Agent": CLIENT_UA}
TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}
LOGIN_FIELDS = "identity_id, method, result, reason, device_id, ip, user_agent"
HOUR = 3600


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


def _claims(access_token: str) -> dict:
    return jwt.decode(access_token, options={"verify_signature": False})


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def _channel(destination: str) -> str:
    return "email" if "@" in destination else "mobile"


def _person(env, destination: str) -> str:
    return env["identity"].create_identity("user", {"type": _channel(destination), "value": destination})["id"]


def _send(env, destination, *, purpose="signin", ip=None, client=None, **body):
    return (client or env["client"]).post(
        "/v1/auth/otp/send", headers={"X-Forwarded-For": ip} if ip else {},
        json={"channel": _channel(destination), "destination": destination, "purpose": purpose, **body})


def _inbox(env, destination, client=None) -> list[dict]:
    resp = (client or env["client"]).post("/v1/auth/dev/inbox", json={"destination": destination})
    assert resp.status_code == 200, resp.text
    return resp.json()["codes"]


def _otp(env, destination, *, purpose="signin", ip=None, client=None) -> tuple[str, str]:
    """A new OTP for ``destination``: its id, and the code the dev inbox received."""
    resp = _send(env, destination, purpose=purpose, ip=ip, client=client)
    assert resp.status_code == 202, resp.text
    return resp.json()["otp_id"], _inbox(env, destination, client)[0]["code"]


def _verify(env, otp_id, code, *, client=None, headers=None, ip=None, **body):
    headers = {**(headers or {}), **({"X-Forwarded-For": ip} if ip else {})}
    return (client or env["client"]).post("/v1/auth/otp/verify", headers=headers,
                                          json={"otp_id": otp_id, "code": code, **body})


def _register(env, token, *, client=None, headers=None, **body):
    return (client or env["client"]).post("/v1/users/register", headers=headers or {},
                                          json={"registration_token": token, "accept_terms": True, **body})


def _registration_token(env, destination) -> str:
    resp = _verify(env, *_otp(env, destination))
    assert resp.status_code == 200 and resp.json()["status"] == "registration_required", resp.text
    return resp.json()["registration_token"]


def _wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1000000:06d}"


def _later(env, seconds: float) -> None:
    env["clock"].offset += seconds


def _at_hour_start(env) -> None:
    """Just after an hour begins, so that no limit window ends during the test."""
    env["clock"].offset = 0
    env["clock"].offset = HOUR - time.time() % HOUR + 1


def _contains_code(haystack: str, code: str) -> bool:
    return re.search(rf"(?<![0-9]){code}(?![0-9])", haystack) is not None


def _with_totp(env, session: dict) -> None:
    """Turn TOTP on for the person of ``session``: then they hold a second factor."""
    enrolled = env["client"].post("/v1/auth/totp/enroll", headers=session["auth"])
    assert enrolled.status_code == 201, enrolled.text
    code = pyotp.TOTP(enrolled.json()["secret"]).at(env["clock"]())
    confirmed = env["client"].post("/v1/auth/totp/confirm", headers=session["auth"], json={"code": code})
    assert confirmed.status_code == 200, confirmed.text


def _mfa_token(env, destination) -> str:
    """The MFA token a sign-in with a code gives someone with TOTP on."""
    resp = _verify(env, *_otp(env, destination))
    assert resp.status_code == 200 and resp.json()["status"] == "mfa_required", resp.text
    return resp.json()["mfa_token"]


# Sending


def _seen(resp) -> tuple:
    """All a caller sees of a send, but for the otp_id and request id that differ every time."""
    body = resp.json()
    headers = sorted((k, v) for k, v in resp.headers.items() if k != "x-request-id")
    return resp.status_code, sorted(body), body["expires_in"], body["resend_after"], \
        is_valid_id(body["otp_id"], "otp"), headers, sorted(resp.headers.keys())


def test_send_is_identical_for_known_and_unknown_destinations(env):
    identity = env["identity"]
    _person(env, MOBILES[0])
    _person(env, "known@example.com")
    _with_totp(env, env["sign_in"](_person(env, "totp@example.com")))
    mfa_token = _mfa_token(env, "totp@example.com")  # a code for recovery is sent only with one
    identity.down = True  # sending never asks identity, so it cannot answer differently
    pairs = [(MOBILES[0], "+91 91234 56789"), ("known@example.com", "unknown@example.com")]
    for purpose in ("signin", "add_identifier", "recovery"):
        bound = {"mfa_token": mfa_token} if purpose == "recovery" else {}
        for known, unknown in pairs:
            a, b = _send(env, known, purpose=purpose, **bound), _send(env, unknown, purpose=purpose, **bound)
            assert a.status_code == 202, a.text
            assert _seen(a) == _seen(b)
            assert a.json()["expires_in"] == 300 and a.json()["resend_after"] == 30
        _later(env, 31)
    identity.down = False
    for known, unknown in pairs:
        assert len(_inbox(env, known)) == len(_inbox(env, unknown)) == 3
    sent = _audits(env, "auth.otp.sent")[1:]  # after the code for the MFA token's sign-in
    assert len(sent) == 12
    assert {(a[0], a[1], a[2], a[4]) for a in sent} == {(None, "anonymous", "otp", "success")}
    assert all(is_valid_id(a[3], "otp") for a in sent)
    assert [a[6] for a in sent[:4]] == [{"channel": "mobile", "purpose": "signin"}] * 2 + \
        [{"channel": "email", "purpose": "signin"}] * 2


def test_code_is_6_digits_and_kv_holds_no_plain_code_or_destination(env, monkeypatch):
    codes = []
    for destination in (MOBILES[0], EMAILS[0]):
        otp_id, code = _otp(env, destination)
        assert re.fullmatch(r"[0-9]{6}", code)
        codes.append(code)
        record = json.loads(env["kv"].get(f"otp:{otp_id}"))
        assert set(record) == {"code_hmac", "purpose", "channel", "destination", "index", "expires_at"}
        assert (record["purpose"], record["channel"]) == ("signin", _channel(destination))
        assert record["destination"].startswith("v1.")  # encrypted
    dump = json.dumps(env["kv"]._d)
    for code in codes:
        assert not _contains_code(dump, code)
    for value in ("+919876543210", "9876543210", "user@example.com", "example.com"):
        assert value not in dump.lower()

    asked = []

    def randbelow(n):
        asked.append(n)
        return 42

    monkeypatch.setattr("aalai_authentication.otp.secrets.randbelow", randbelow)
    assert _otp(env, "zero@example.com")[1] == "000042" and asked == [1000000]


def test_otp_expires_after_300s(env):
    _person(env, MOBILES[0])
    first, second = _otp(env, MOBILES[0]), _otp(env, "user@example.com")
    ttl = env["kv"]._d[f"otp:{first[0]}"][1] - time.monotonic()
    assert 295 < ttl <= 300
    _later(env, 299)
    assert _verify(env, *first).status_code == 200
    _later(env, 2)
    resp = _verify(env, *second)
    assert (resp.status_code, _code(resp)) == (400, "invalid_otp")


def test_five_wrong_codes_kill_the_otp(env):
    _person(env, MOBILES[0])
    otp_id, code = _otp(env, MOBILES[0])
    for _ in range(4):
        resp = _verify(env, otp_id, _wrong(code))
        assert (resp.status_code, _code(resp)) == (400, "invalid_otp")
    assert env["kv"].get(f"otp:{otp_id}") is not None
    assert _code(_verify(env, otp_id, _wrong(code))) == "invalid_otp"
    assert env["kv"].get(f"otp:{otp_id}") is None  # the fifth failure deleted it
    assert _code(_verify(env, otp_id, code)) == "invalid_otp"  # the right code, too late

    _later(env, 31)
    otp_id, code = _otp(env, MOBILES[0])
    for _ in range(4):
        _verify(env, otp_id, _wrong(code))
    assert _verify(env, otp_id, code).status_code == 200  # the fifth try is still a try
    failed = _audits(env, "auth.otp.failed")
    assert len(failed) == 10
    assert {a[:3] + a[4:6] for a in failed} == {(None, "anonymous", "otp", "denied", "invalid_otp")}
    assert all(a[6] == {} for a in failed)
    assert [r["result"] for r in _logins(env)] == ["failure"] * 10 + ["success"]


def _lock_out(env, ip) -> tuple[tuple, tuple]:
    """Ten wrong codes from ``ip`` for MOBILES[0], the tenth answered 429; two OTPs are still alive."""
    first = _otp(env, MOBILES[0], ip=ip)
    for _ in range(5):
        assert _code(_verify(env, first[0], _wrong(first[1]), ip=ip)) == "invalid_otp"
    _later(env, 31)
    second = _otp(env, MOBILES[1], ip=ip)
    for _ in range(4):
        assert _code(_verify(env, second[0], _wrong(second[1]), ip=ip)) == "invalid_otp"
    assert _events(env, "security.detected") == []
    _later(env, 31)
    third = _otp(env, MOBILES[2], ip=ip)
    locked = _verify(env, third[0], _wrong(third[1]), ip=ip)
    assert (locked.status_code, _code(locked)) == (429, "otp_locked")
    assert locked.headers["retry-after"] == "900"
    return second, third


def test_destination_lockout_after_10_failures_raises_security_event(env):
    _at_hour_start(env)
    _person(env, MOBILES[0])
    second, third = _lock_out(env, ATTACKER)
    assert _events(env, "security.detected") == [{"kind": "otp_lockout", "severity": "medium"}]
    right = _verify(env, *second, ip=ATTACKER)  # even the right code waits
    assert (right.status_code, _code(right)) == (429, "otp_locked")
    assert 0 < int(right.headers["retry-after"]) <= 900
    resend = _send(env, MOBILES[3], ip=ATTACKER)  # however the number is spelt
    assert (resend.status_code, _code(resend)) == (429, "otp_locked")
    assert _send(env, "user@example.com", ip=ATTACKER).status_code == 202  # other destinations are not locked
    assert _audits(env, "auth.otp.failed")[-2:] == [
        (None, "anonymous", "otp", third[0], "denied", "otp_locked", {}),
        (None, "anonymous", "otp", second[0], "denied", "otp_locked", {})]

    _later(env, 31)
    other = _otp(env, MOBILES[0], ip=OTHER_IP)
    assert _code(_verify(env, other[0], _wrong(other[1]), ip=OTHER_IP)) == "invalid_otp"
    assert len(_events(env, "security.detected")) == 1  # one alarm for the number in this hour
    _later(env, 901)
    assert _verify(env, *_otp(env, MOBILES[0], ip=ATTACKER), ip=ATTACKER).status_code == 200


def test_lockout_from_one_ip_does_not_lock_the_destination_for_others(env):
    _at_hour_start(env)
    person = _person(env, MOBILES[0])
    second, _ = _lock_out(env, ATTACKER)
    _later(env, 31)
    resp = _verify(env, *_otp(env, MOBILES[3], ip=CLIENT_IP), ip=CLIENT_IP)
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["sub"] == person
    assert _code(_verify(env, *second, ip=ATTACKER)) == "otp_locked"  # the attacker still is locked out


def test_lock_does_not_rearm_on_one_failure_after_expiry(env):
    _at_hour_start(env)
    _person(env, MOBILES[0])
    _lock_out(env, ATTACKER)
    _later(env, 901)  # the lock is over; the hour of the ten failures is not
    otp_id, code = _otp(env, MOBILES[0], ip=ATTACKER)
    wrong = _verify(env, otp_id, _wrong(code), ip=ATTACKER)
    assert (wrong.status_code, _code(wrong)) == (400, "invalid_otp")
    assert _verify(env, otp_id, code, ip=ATTACKER).status_code == 200


def test_send_limits_per_destination_and_ip_with_cooldown(env):
    """A destination's 30 s between codes and its 5 codes in 15 minutes are counted per client IP."""
    _at_hour_start(env)
    assert _send(env, MOBILES[0]).status_code == 202
    resp = _send(env, MOBILES[0])
    assert (resp.status_code, _code(resp)) == (429, "rate_limited")
    assert 0 < int(resp.headers["retry-after"]) <= 30
    assert _send(env, MOBILES[1], ip=OTHER_IP).status_code == 202  # another IP waits for its own sends only
    for _ in range(4):
        _later(env, 31)
        assert _send(env, MOBILES[0]).status_code == 202
    _later(env, 31)
    resp = _send(env, MOBILES[0])  # a sixth within 15 minutes
    assert (resp.status_code, _code(resp)) == (429, "rate_limited")
    assert 740 <= int(resp.headers["retry-after"]) <= 745  # when this 15-minute window ends
    resp = _send(env, MOBILES[2], ip=OTHER_IP)  # its second: the five were this IP's own
    assert resp.status_code == 202, resp.text
    _later(env, 745)
    assert _send(env, MOBILES[0]).status_code == 202

    ip = "198.51.100.9"
    for i in range(30):
        assert _send(env, f"user{i}@example.com", ip=ip).status_code == 202
    resp = _send(env, "user30@example.com", ip=ip)
    assert (resp.status_code, _code(resp)) == (429, "rate_limited")
    assert 0 < int(resp.headers["retry-after"]) <= HOUR
    assert _send(env, "user30@example.com", ip="198.51.100.10").status_code == 202


def _at(env, when: float) -> None:
    """The app's clock moved on to ``when``."""
    env["clock"].offset += when - env["clock"]()


def test_one_ip_cannot_exhaust_a_destination_for_another_ip(env):
    """One IP asking at the start of every 15-minute window, 31 s apart, takes only its own five codes: for
    six hours of it, the person, asking from their own IP, gets a code each time, even mid-burst."""
    _at_hour_start(env)
    _person(env, MOBILES[0])
    hour = env["clock"]() - 1  # when this hour began: the 15-minute windows begin with it
    got = []
    for quarter in range(24):
        start = hour + quarter * 900 + 1
        for n in range(5):
            _at(env, start + n * 31)
            assert _send(env, MOBILES[n % 4], ip=ATTACKER).status_code == 202
            if n == 1:  # in the attacker's cooldown, not the person's
                got.append(_send(env, MOBILES[0], ip=CLIENT_IP).status_code)
        _at(env, start + 5 * 31)
        assert _code(_send(env, MOBILES[0], ip=ATTACKER)) == "rate_limited"  # its five are spent
        _at(env, start + 500)  # its budget for the window is spent; the person's is not
        got.append(_send(env, MOBILES[2], ip=CLIENT_IP).status_code)
    assert got == [202] * 48
    assert len(_inbox(env, MOBILES[0])) > 0
    assert _events(env, "security.detected") == []  # 28 an hour, under the 30 every IP together may have


def _refusal(resp) -> tuple:
    """What a caller sees of a refused send, but for the request id."""
    error = resp.json()["error"]
    return resp.status_code, error["code"], error["message"], sorted(error["details"]), sorted(resp.headers)


def test_cross_ip_cap_per_destination_raises_security_event(env):
    """Every IP together may have 30 codes an hour for one destination, however spelt. The next is refused
    as any limit is, alike for a destination with an account and one without, and raises a high alarm, once."""
    _at_hour_start(env)
    _person(env, MOBILES[0])
    known, unknown = MOBILES, ["+91 91234 56789", "09123456789", "9123456789", "0091 91234 56789"]
    ips = [f"198.51.100.{n}" for n in range(1, 9)]
    for round in range(5):  # six IPs, each within its own five codes and 30 s between them
        for n, ip in enumerate(ips[:6]):
            for spellings in (known, unknown):
                resp = _send(env, spellings[(round + n) % 4], ip=ip)
                assert resp.status_code == 202, resp.text
        _later(env, 31)
    assert _events(env, "security.detected") == []

    capped = [_send(env, known[3], ip=ips[6]), _send(env, unknown[3], ip=ips[6])]  # a seventh IP, fresh
    for resp in capped:
        assert (resp.status_code, _code(resp)) == (429, "rate_limited"), resp.text
        assert HOUR - 200 < int(resp.headers["retry-after"]) <= HOUR  # when this hour ends
        assert int(resp.json()["error"]["details"]["retry_after"]) == int(resp.headers["retry-after"])
    assert _refusal(capped[0]) == _refusal(capped[1])
    flood = {"kind": "otp_flood", "severity": "high"}
    assert _events(env, "security.detected") == [flood, flood]  # one for each destination; they name nobody
    assert _code(_send(env, known[0], ip=ips[7])) == "rate_limited"
    assert _events(env, "security.detected") == [flood, flood]  # once an hour
    assert len(_audits(env, "auth.otp.sent")) == 60  # thirty codes for each, and none since
    assert _send(env, "user@example.com", ip=ips[6]).status_code == 202  # other destinations go on

    _later(env, HOUR)
    assert _send(env, known[0], ip=ips[7]).status_code == 202  # a new hour


def test_destination_spellings_share_limits_and_identity(env):
    _at_hour_start(env)
    person = _person(env, MOBILES[0])
    otp_ids = [_send(env, MOBILES[1]).json()["otp_id"]]
    assert _code(_send(env, MOBILES[2])) == "rate_limited"  # one cooldown for every spelling
    for spelling in (MOBILES[3], MOBILES[0], MOBILES[2], MOBILES[1]):
        _later(env, 31)
        resp = _send(env, spelling)
        assert resp.status_code == 202, resp.text
        otp_ids.append(resp.json()["otp_id"])
    _later(env, 31)
    assert _code(_send(env, MOBILES[3])) == "rate_limited"  # five sends for the number, however spelt
    assert _code(_send(env, TRUNK_ZERO[0])) == "rate_limited"
    inboxes = [_inbox(env, spelling) for spelling in MOBILES + TRUNK_ZERO]
    assert len(inboxes[0]) == 5 and all(inbox == inboxes[0] for inbox in inboxes)
    signed_in = _verify(env, otp_ids[-1], inboxes[2][0]["code"])  # the newest code, read under another spelling
    assert _claims(signed_in.json()["access_token"])["sub"] == person

    otp_id = _send(env, EMAILS[0]).json()["otp_id"]
    assert _code(_send(env, EMAILS[1])) == "rate_limited"
    token = _verify(env, otp_id, _inbox(env, EMAILS[1])[0]["code"]).json()["registration_token"]
    registered = _register(env, token).json()["aalai_id"]
    assert env["identity"].lookup("email", "USER@example.com")["identity_id"] == registered

    for channel, value in (("mobile", "12345"), ("email", "not-an-email"), ("mobile", "user@example.com"),
                           ("email", ""), ("mobile", "\ud800")):
        # json.dumps escapes a lone surrogate, which the client's own encoder cannot send
        resp = env["client"].post("/v1/auth/otp/send", headers={"content-type": "application/json"},
                                  content=json.dumps({"channel": channel, "destination": value, "purpose": "signin"}))
        assert (resp.status_code, _code(resp)) == (422, "invalid_identifier"), value
    resp = env["client"].post("/v1/auth/otp/send", json={"channel": "sms", "destination": MOBILES[0],
                                                         "purpose": "signin"})
    assert resp.status_code == 422
    inbox = env["client"].post("/v1/auth/dev/inbox", json={"destination": "12345"})
    assert (inbox.status_code, _code(inbox)) == (422, "invalid_identifier")


# Signing in and registering


def test_signin_existing_account_gets_tokens_with_amr_otp_and_login_event(env):
    person = _person(env, MOBILES[0])
    otp_id, code = _otp(env, MOBILES[1])
    assert _code(_verify(env, otp_id, _wrong(code), headers=PHONE)) == "invalid_otp"
    resp = _verify(env, otp_id, code, headers=PHONE, device={"name": "Phone", "platform": "android"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == TOKEN_FIELDS | {"device_token"}
    assert resp.headers["cache-control"] == "no-store"
    claims = _claims(body["access_token"])
    assert (claims["sub"], claims["aalai_kind"], claims["sid"], claims["amr"]) == \
        (person, "user", body["session_id"], ["otp"])
    device_id = env["identity"].devices[body["device_token"]]["device_id"]
    assert _rows(env, "select identity_id, device_id, amr, ip, user_agent from sessions") == [
        {"identity_id": person, "device_id": device_id, "amr": ["otp"], "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    assert _logins(env) == [
        {"identity_id": None, "method": "otp", "result": "failure", "reason": "invalid_otp", "device_id": None,
         "ip": CLIENT_IP, "user_agent": CLIENT_UA},
        {"identity_id": person, "method": "otp", "result": "success", "reason": None, "device_id": device_id,
         "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    assert _audits(env, "auth.otp.sent") == [
        (None, "anonymous", "otp", otp_id, "success", None, {"channel": "mobile", "purpose": "signin"})]
    assert _audits(env, "auth.otp.failed") == [(None, "anonymous", "otp", otp_id, "denied", "invalid_otp", {})]
    assert _audits(env, "auth.login.succeeded") == [
        (person, "user", "session", body["session_id"], "success", None, {"method": "otp"})]
    assert env["client"].post("/v1/auth/token", json={"refresh_token": body["refresh_token"]}).status_code == 200

    _later(env, 31)
    cookie = _verify(env, *_otp(env, MOBILES[2]), device={"device_token": body["device_token"]},
                     refresh_delivery="cookie")
    assert set(cookie.json()) == TOKEN_FIELDS - {"refresh_token"}  # a known device gets no new token
    assert cookie.headers["set-cookie"].startswith("aalai_rt=")


def test_signin_to_unavailable_account_is_403_without_session(env):
    person = _person(env, MOBILES[0])
    env["identity"].identities[person]["status"] = "suspended"
    otp_id, code = _otp(env, MOBILES[0])
    resp = _verify(env, otp_id, code)
    assert (resp.status_code, _code(resp)) == (403, "account_unavailable")
    assert _rows(env, "select 1 from sessions") == [] and env["identity"].devices == {}
    assert _audits(env, "auth.login.failed") == [
        (None, "anonymous", "otp", otp_id, "denied", "account_unavailable", {"method": "otp"})]
    assert [(r["identity_id"], r["result"], r["reason"]) for r in _logins(env)] == [
        (person, "failure", "account_unavailable")]


def test_signin_unknown_destination_gets_registration_token(env):
    otp_id, code = _otp(env, "new@example.com")
    resp = _verify(env, otp_id, code, headers=PHONE)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == {"status", "registration_token"} and body["status"] == "registration_required"
    assert resp.headers["cache-control"] == "no-store"
    token = body["registration_token"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)  # 32 random bytes, base64url
    # Only its SHA-256 is kept, with the destination encrypted, for 10 minutes.
    key = "registration:" + hashlib.sha256(token.encode()).hexdigest()
    raw = env["kv"].get(key)
    assert json.loads(raw)["destination"].startswith("v1.") and "example.com" not in raw
    assert 595 < env["kv"]._d[key][1] - time.monotonic() <= 600
    assert token not in json.dumps(env["kv"]._d)
    assert _rows(env, "select 1 from sessions") == [] and env["identity"].identities == {}
    assert _logins(env) == [{"identity_id": None, "method": "otp", "result": "registration_required",
                             "reason": None, "device_id": None, "ip": CLIENT_IP, "user_agent": CLIENT_UA}]
    assert _code(_verify(env, otp_id, code)) == "invalid_otp"  # the OTP is spent


@pytest.mark.parametrize("terms", [{"accept_terms": False}, {}, {"accept_terms": None}, {"accept_terms": "true"},
                                   {"accept_terms": 1}], ids=["false", "missing", "null", "string", "one"])
def test_register_refuses_unless_terms_are_accepted(env, terms):
    token = _registration_token(env, "new@example.com")
    refused = env["client"].post("/v1/users/register", json={"registration_token": token, **terms})
    assert (refused.status_code, _code(refused)) == (422, "terms_not_accepted")
    assert _register(env, token).status_code == 201  # a refusal does not spend the token


def test_register_creates_identity_and_tokens_and_token_is_single_use(env):
    identity = env["identity"]
    token = _registration_token(env, "+91 91234 56789")
    resp = _register(env, token, headers=PHONE, device={"name": "Phone"})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert set(body) == TOKEN_FIELDS | {"aalai_id", "did", "device_token"}
    assert resp.headers["cache-control"] == "no-store"
    person = body["aalai_id"]
    assert identity.identities[person]["did"] == body["did"]
    assert identity.lookup("mobile", "09123456789")["identity_id"] == person
    claims = _claims(body["access_token"])
    assert (claims["sub"], claims["sid"], claims["amr"]) == (person, body["session_id"], ["otp"])
    assert _audits(env, "auth.user.registered") == [
        (person, "user", "session", body["session_id"], "success", None, {"method": "otp"})]
    device_id = identity.devices[body["device_token"]]["device_id"]
    assert _logins(env)[-1] == {"identity_id": person, "method": "otp", "result": "success", "reason": None,
                                "device_id": device_id, "ip": CLIENT_IP, "user_agent": CLIENT_UA}

    again = _register(env, token)
    assert (again.status_code, _code(again)) == (400, "invalid_registration_token")
    assert len(identity.identities) == 1
    _later(env, 31)
    assert _claims(_verify(env, *_otp(env, "09123456789")).json()["access_token"])["sub"] == person

    late = _registration_token(env, "late@example.com")
    _later(env, 601)
    assert _code(_register(env, late)) == "invalid_registration_token"
    for bad in ("", "x" * 600, new_id("otp")):
        assert _code(_register(env, bad)) == "invalid_registration_token"
    assert len(identity.identities) == 1


def test_register_identifier_taken_409(env):
    token = _registration_token(env, "+91 91234 56789")
    other = _person(env, "09123456789")  # someone registered the number meanwhile
    resp = _register(env, token)
    assert (resp.status_code, _code(resp)) == (409, "identifier_taken")
    assert _code(_register(env, token)) == "invalid_registration_token"  # spent
    assert list(env["identity"].identities) == [other]
    assert _rows(env, "select 1 from sessions") == []


def test_new_device_login_raises_security_event(env):
    _person(env, MOBILES[0])
    first = _verify(env, *_otp(env, MOBILES[0])).json()
    assert _events(env, "security.detected") == [
        {"kind": "new_device_login", "severity": "low", "session_id": first["session_id"]}]
    _later(env, 31)
    again = _verify(env, *_otp(env, MOBILES[0]), device={"device_token": first["device_token"]}).json()
    assert "device_token" not in again
    assert len(_events(env, "security.detected")) == 1  # a known device
    registered = _register(env, _registration_token(env, "new@example.com")).json()
    assert "device_token" in registered  # a new device, but nobody is warned of their own first sign-in
    assert len(_events(env, "security.detected")) == 1


class GatedKV:
    """Holds every reader of an OTP or registration record until all the racers have read it."""

    RECORD = re.compile(r"(otp|registration):[^:]+")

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
    """The app on the in-memory KV, or on a private redis-server, with every record read gated."""
    server = TempRedis.start(tmp_path / "redis") if request.param == "redis" else None
    kv = GatedKV(RedisKV(server.url, prefix="aalai:authentication:") if server else MemoryKV())
    app = build_app(env["settings"], kv=kv, clock=env["clock"], identity=env["identity"])
    yield kv, app
    if server:
        server.stop()


def _race(kv, app, racers: int, call) -> list:
    results, lock = [], threading.Lock()

    def run():
        resp = call(TestClient(app, raise_server_exceptions=False))
        with lock:
            results.append(resp)

    kv.barrier = threading.Barrier(racers)
    threads = [threading.Thread(target=run) for _ in range(racers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    kv.barrier = None
    return results


def test_concurrent_verify_issues_once(env, race):
    kv, app = race
    client, racers = TestClient(app, raise_server_exceptions=False), 10
    person = _person(env, MOBILES[0])
    otp_id, code = _otp(env, MOBILES[0], client=client)
    results = _race(kv, app, racers, lambda c: _verify(env, otp_id, code, client=c))
    assert sorted(r.status_code for r in results) == [200] + [400] * (racers - 1), [r.text for r in results]
    assert {_code(r) for r in results if r.status_code == 400} == {"invalid_otp"}
    assert _rows(env, "select identity_id from sessions") == [{"identity_id": person}]

    otp_id, code = _otp(env, "new@example.com", client=client)
    results = _race(kv, app, racers, lambda c: _verify(env, otp_id, code, client=c))
    [won] = [r for r in results if r.status_code == 200]
    token = won.json()["registration_token"]
    results = _race(kv, app, racers, lambda c: _register(env, token, client=c))
    assert sorted(r.status_code for r in results) == [201] + [400] * (racers - 1), [r.text for r in results]
    assert {_code(r) for r in results if r.status_code == 400} == {"invalid_registration_token"}
    assert len(env["identity"].identities) == 2
    assert len(_rows(env, "select 1 from sessions")) == 2

    otp_id, code = _otp(env, "guess@example.com", client=client)
    results = _race(kv, app, racers, lambda c: _verify(env, otp_id, _wrong(code), client=c))
    assert {(r.status_code, _code(r)) for r in results} == {(400, "invalid_otp")}
    assert _code(_verify(env, otp_id, code, client=client)) == "invalid_otp"  # ten parallel guesses had five tries


# Adding identifiers


def test_add_identifier_requires_otp_for_that_destination(env):
    c, identity = env["client"], env["identity"]
    s = env["sign_in"]()  # tokens are minted before the clock moves: the verifier checks iat in real time
    person = s["identity_id"]
    agent = env["sign_in"](new_id("agt"))
    delegated = env["app"].state.issuer.access_token(sub=person, kind="user", sid=s["session_id"],
                                                     act=new_id("agt"))

    def add(otp_id, code, auth=s["auth"]):
        return c.post("/v1/auth/identifiers", json={"otp_id": otp_id, "code": code}, headers=auth or {})

    signin_otp = _otp(env, "user@example.com")
    assert _code(add(*signin_otp)) == "invalid_otp"  # an OTP for signing in adds nothing
    _later(env, 31)
    otp_id, code = _otp(env, "user@example.com", purpose="add_identifier")
    assert _code(_verify(env, otp_id, code)) == "invalid_otp"  # nor does this one sign in
    assert _code(add(otp_id, _wrong(code))) == "invalid_otp"
    assert add(otp_id, code, auth=None).status_code == 401
    resp = add(otp_id, code)
    assert resp.status_code == 201, resp.text
    assert set(resp.json()) == {"credential_id"}
    assert identity.lookup("email", "User@Example.COM")["identity_id"] == person
    assert _audits(env, "auth.identifier.added") == [
        (person, "user", "identifier", resp.json()["credential_id"], "success", None, {"type": "email"})]
    assert _code(add(otp_id, code)) == "invalid_otp"  # once

    _person(env, MOBILES[0])
    taken = add(*_otp(env, MOBILES[1], purpose="add_identifier"))  # someone else's number
    assert (taken.status_code, _code(taken)) == (409, "identifier_taken")
    assert identity.lookup("mobile", MOBILES[0])["identity_id"] != person

    pending = _otp(env, "other@example.com", purpose="add_identifier")
    for auth in (agent["auth"], _bearer(delegated)):
        resp = add(*pending, auth=auth)
        assert (resp.status_code, _code(resp)) == (403, "user_required")
    assert add(*pending).status_code == 201  # refusing the others did not spend the OTP


def _refreshed(env, session: dict) -> dict:
    """``session`` carried on by its refresh token: an access token of now, and the session as old as it was."""
    resp = env["client"].post("/v1/auth/token", json={"refresh_token": session["refresh_token"]})
    assert resp.status_code == 200, resp.text
    return {**session, "auth": _bearer(resp.json()["access_token"])}


def _add(env, otp, session):
    return env["client"].post("/v1/auth/identifiers", json={"otp_id": otp[0], "code": otp[1]},
                              headers=session["auth"])


def test_adding_an_identifier_needs_a_fresh_non_qr_session(env):
    """Every verified identifier signs in and recovers the account: adding one is a factor change."""
    identity = env["identity"]
    env["clock"].offset = -700  # then on 601 s: an access token minted then is good by the real clock
    old = env["sign_in"]()
    person = old["identity_id"]
    _later(env, 10)
    recent = env["sign_in"](person)
    _later(env, 591)
    stale, recent = _refreshed(env, old), _refreshed(env, recent)  # sessions 601 s and 591 s old
    by_qr = env["sign_in"](person, amr=("qr",))  # approved from another session: nothing proved here

    # A session older than 600 s, or a QR sign-in's however new, may not add one; the code stays unspent.
    otp = _otp(env, "added@example.com", purpose="add_identifier")
    for session in (stale, by_qr):
        resp = _add(env, otp, session)
        assert (resp.status_code, _code(resp)) == (403, "reauthentication_required"), session["session_id"]
    assert identity.lookup("email", "added@example.com") is None
    assert _audits(env, "auth.identifier.added") == []
    resp = _add(env, otp, recent)
    assert resp.status_code == 201, resp.text
    assert identity.lookup("email", "added@example.com")["identity_id"] == person


def test_adding_an_identifier_needs_mfa_once_a_second_factor_is_held(env):
    identity = env["identity"]
    one = env["sign_in"]()  # a session from a code alone, just begun
    person = one["identity_id"]
    _with_totp(env, one)

    # Once they hold a second factor, one factor alone adds no identifier, however fresh its session.
    otp = _otp(env, "second@example.com", purpose="add_identifier")
    for session in (one, env["sign_in"](person), env["sign_in"](person, amr=("qr",))):
        resp = _add(env, otp, session)
        assert (resp.status_code, _code(resp)) == (403, "mfa_required"), session["session_id"]
    assert identity.lookup("email", "second@example.com") is None

    # A multi-factor session may, and so may a recovery's, which may replace a lost factor.
    assert _add(env, otp, env["sign_in"](person, amr=("otp", "totp", "mfa"))).status_code == 201
    otp = _otp(env, "+91 91234 56789", purpose="add_identifier")
    assert _add(env, otp, env["sign_in"](person, amr=("recovery",))).status_code == 201
    assert identity.lookup("email", "second@example.com")["identity_id"] == person
    assert identity.lookup("mobile", "+91 91234 56789")["identity_id"] == person


# Removing identifiers


def _remove(env, credential_id, session):
    return env["client"].delete(f"/v1/auth/identifiers/{credential_id}", headers=session["auth"])


def _two_identifiers(env) -> tuple[str, str, str]:
    """A person with an email address and a mobile number: their AALAI ID, and the two credential ids."""
    person = _person(env, "user@example.com")
    email = env["identity"].add_identifier(person, "email", "user@example.com")["credential_id"]
    mobile = env["identity"].add_identifier(person, "mobile", MOBILES[0])["credential_id"]
    return person, email, mobile


def test_removing_an_identifier_needs_a_fresh_non_qr_session(env):
    """Removing an identifier is a factor change too: otherwise a stolen fresh token could add the thief's
    identifier, remove every one of the person's own, and leave the account to the thief alone."""
    identity = env["identity"]
    person, email, mobile = _two_identifiers(env)
    env["clock"].offset = -700  # then on 601 s: an access token minted then is good by the real clock
    old = env["sign_in"](person)
    _later(env, 10)
    recent = env["sign_in"](person)
    _later(env, 591)
    stale, recent = _refreshed(env, old), _refreshed(env, recent)  # sessions 601 s and 591 s old
    by_qr = env["sign_in"](person, amr=("qr",))
    agent = env["sign_in"](new_id("agt"))
    delegated = env["app"].state.issuer.access_token(sub=person, kind="user", sid=recent["session_id"],
                                                     act=new_id("agt"))

    for session in (stale, by_qr):
        resp = _remove(env, mobile, session)
        assert (resp.status_code, _code(resp)) == (403, "reauthentication_required"), session["session_id"]
    for auth in (agent["auth"], _bearer(delegated)):
        resp = _remove(env, mobile, {"auth": auth})
        assert (resp.status_code, _code(resp)) == (403, "user_required")
    assert env["client"].delete(f"/v1/auth/identifiers/{mobile}").status_code == 401
    assert identity.lookup("mobile", MOBILES[0])["identity_id"] == person
    assert _audits(env, "auth.identifier.removed") == []

    resp = _remove(env, mobile, recent)
    assert resp.status_code == 204, resp.text
    assert identity.lookup("mobile", MOBILES[0]) is None
    assert _audits(env, "auth.identifier.removed") == [
        (person, "user", "identifier", mobile, "success", None, {"type": "mobile"})]

    last = _remove(env, email, recent)
    assert (last.status_code, _code(last)) == (409, "last_identifier")
    theirs = env["identity"].add_identifier(_person(env, "other@example.com"), "mobile", MOBILES[1])["credential_id"]
    identity.add_identifier(person, "email", "second@example.com")
    for credential_id in (theirs, mobile, new_id("idc"), "..%2F..%2Finternal", "x"):
        unknown = _remove(env, credential_id, recent)  # another person's, one gone, or none at all
        assert (unknown.status_code, _code(unknown)) == (404, "not_found"), credential_id
    assert identity.lookup("mobile", MOBILES[1]) is not None
    assert len(_audits(env, "auth.identifier.removed")) == 1


def test_removing_an_identifier_needs_mfa_once_a_second_factor_is_held(env):
    identity = env["identity"]
    person, email, mobile = _two_identifiers(env)
    one = env["sign_in"](person)  # a session from a code alone, just begun
    _with_totp(env, one)

    for session in (one, env["sign_in"](person), env["sign_in"](person, amr=("qr",))):
        resp = _remove(env, mobile, session)
        assert (resp.status_code, _code(resp)) == (403, "mfa_required"), session["session_id"]
    assert identity.lookup("mobile", MOBILES[0])["identity_id"] == person

    # A multi-factor session may, and so may a recovery's, which may replace a lost factor.
    assert _remove(env, mobile, env["sign_in"](person, amr=("otp", "totp", "mfa"))).status_code == 204
    second = identity.add_identifier(person, "email", "second@example.com")["credential_id"]
    assert _remove(env, second, env["sign_in"](person, amr=("recovery",))).status_code == 204
    assert identity.lookup("mobile", MOBILES[0]) is None and identity.lookup("email", "second@example.com") is None
    assert identity.lookup("email", "user@example.com")["identity_id"] == person


# Secrecy, outages, and the dev inbox


def test_no_code_or_destination_in_logs_outbox_or_audit(env, caplog):
    caplog.set_level(logging.DEBUG)
    _person(env, MOBILES[0])
    otp_id, code = _otp(env, MOBILES[1])
    codes = [code, _wrong(code)]
    _verify(env, otp_id, _wrong(code))
    signed_in = _verify(env, otp_id, code).json()
    otp_id, code = _otp(env, EMAILS[0])
    codes.append(code)
    token = _verify(env, otp_id, code).json()["registration_token"]
    registered = _register(env, token).json()
    otp_id, code = _otp(env, "second@example.com", purpose="add_identifier")
    codes.append(code)
    added = env["client"].post("/v1/auth/identifiers", json={"otp_id": otp_id, "code": code},
                               headers=_bearer(registered["access_token"]))
    assert added.status_code == 201
    assert _send(env, "+91 12345").status_code == 422
    assert _verify(env, "ab@example.com", "x").status_code == 400  # a stray value is never echoed or recorded

    secrets = [signed_in["refresh_token"], signed_in["device_token"], token, registered["refresh_token"],
               registered["device_token"]]
    destinations = [v.strip() for v in MOBILES + EMAILS] + [
        "+919876543210", "second@example.com", "+91 12345", "ab@example.com"]
    outbox = json.dumps(_rows(env, "select type, subject, data from event_outbox"), default=str)
    logins = json.dumps(_rows(env, "select * from login_events"), default=str)
    for where in (outbox, logins, caplog.text):
        for value in destinations + secrets:
            assert value not in where
        for value in codes:
            assert not _contains_code(where, value)
    people = {registered["aalai_id"], *env["identity"].identities}
    for record in _events(env, "audit.recorded"):
        assert record["resource_id"] is None or record["resource_id"][:4] in ("otp_", "ses_", "idc_")
        assert not any(p in json.dumps(record["details"]) for p in people)


def test_otp_store_down_is_503(env):
    kv, c = env["kv"], env["client"]
    s = env["sign_in"]()
    _person(env, MOBILES[0])
    otp_id, code = _otp(env, MOBILES[0])
    token = _registration_token(env, "new@example.com")
    add_otp = _otp(env, "added@example.com", purpose="add_identifier")
    sessions_before = len(_rows(env, "select 1 from sessions"))

    def unavailable(resp):
        assert resp.status_code == 503, resp.text
        assert _code(resp) == "otp_store_unavailable"

    for down in ("reads_down", "writes_down"):
        setattr(kv, down, True)
        unavailable(_send(env, "other@example.com"))
        unavailable(_verify(env, otp_id, code))
        unavailable(_register(env, token))
        if down == "reads_down":
            unavailable(c.post("/v1/auth/dev/inbox", json={"destination": MOBILES[0]}))
        else:  # with reads down the access token cannot be checked either (session_store_unavailable)
            unavailable(c.post("/v1/auth/identifiers", json={"otp_id": add_otp[0], "code": add_otp[1]},
                               headers=s["auth"]))
        setattr(kv, down, False)
    assert len(_rows(env, "select 1 from sessions")) == sessions_before
    assert len(env["identity"].identities) == 2
    # Nothing was accepted, and nothing was spent.
    assert _verify(env, otp_id, code).status_code == 200
    assert _register(env, token).status_code == 201
    assert c.post("/v1/auth/identifiers", json={"otp_id": add_otp[0], "code": add_otp[1]},
                  headers=s["auth"]).status_code == 201


class RecordingSender:
    def __init__(self):
        self.sent = []

    def send(self, channel, destination, code, purpose):
        self.sent.append((channel, destination, code, purpose))


def test_dev_inbox_absent_in_prod(env):
    prod = env["settings"].model_copy(update={"env": "prod"})
    kv = MemoryKV()
    with pytest.raises(RuntimeError, match="no OTP sender"):
        build_app(prod, kv=kv, identity=FakeIdentity())
    with pytest.raises(RuntimeError, match="dev inbox"):
        build_app(prod.model_copy(update={"dev_inbox": True}), kv=kv, identity=FakeIdentity())
    inbox = DevInboxSender(kv, FieldCipher(b"k" * 32), b"i" * 32)
    with pytest.raises(RuntimeError, match="dev inbox"):
        build_app(prod, kv=kv, identity=FakeIdentity(), otp_sender=inbox)

    sender = RecordingSender()
    client = TestClient(build_app(prod, kv=kv, identity=FakeIdentity(), otp_sender=sender),
                        raise_server_exceptions=False)
    assert _send(env, MOBILES[1], client=client).status_code == 202
    [(channel, destination, code, purpose)] = sender.sent
    assert (channel, destination, purpose) == ("mobile", "+919876543210", "signin")
    assert re.fullmatch(r"[0-9]{6}", code)
    assert client.post("/v1/auth/dev/inbox", json={"destination": MOBILES[1]}).status_code == 404

    dev_off = env["settings"].model_copy(update={"dev_inbox": False})
    client = TestClient(build_app(dev_off, kv=kv, identity=FakeIdentity(), otp_sender=RecordingSender()),
                        raise_server_exceptions=False)
    assert client.post("/v1/auth/dev/inbox", json={"destination": MOBILES[1]}).status_code == 404
    assert env["client"].post("/v1/auth/dev/inbox", json={"destination": MOBILES[1]}).status_code == 200
