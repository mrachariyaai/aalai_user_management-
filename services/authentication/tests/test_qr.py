"""QR login: a browser shows a QR code, a signed-in phone approves it, and the browser's poll gets tokens once."""
import base64
import hashlib
import json
import logging
import re
import threading
from datetime import datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_authentication.identity_client import DeviceInfo
from aalai_common.errors import Unauthorized
from aalai_common.ids import is_valid_id, new_id

PHONE_IP, PHONE_UA = "203.0.113.7", "TestPhone/1.0"
PHONE = {"X-Forwarded-For": PHONE_IP, "User-Agent": PHONE_UA}  # the person approving
BROWSER_IP = "198.51.100.23"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
BROWSER = {"X-Forwarded-For": BROWSER_IP, "User-Agent": BROWSER_UA}  # the one asking to be signed in
TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}
CREATED_FIELDS = {"qr_session_id", "nonce", "poll_secret", "qr_payload", "expires_in"}
SECRET = re.compile(r"[A-Za-z0-9_-]{43}")  # 32 random bytes, base64url
INVALID_QR = (400, "invalid_qr", "This QR code is not valid", {})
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


def _claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def _later(env, seconds: float) -> None:
    env["clock"].offset += seconds


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _b64json(value) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def _create(env, *, client=None, headers=BROWSER, **body) -> dict:
    resp = (client or env["client"]).post("/v1/auth/qr/session", json=body or None, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _inspect(env, person, payload, *, headers=PHONE):
    return env["client"].post("/v1/auth/qr/inspect", json={"qr_payload": payload},
                              headers={**person["auth"], **headers})


def _answer(env, person, payload, decision="approve", *, headers=PHONE):
    return env["client"].post("/v1/auth/qr/approve", json={"qr_payload": payload, "decision": decision},
                              headers={**person["auth"], **headers})


def _poll(env, qr, *, client=None, headers=BROWSER, secret=None, **body):
    poll_secret = qr["poll_secret"] if secret is None else secret
    return (client or env["client"]).post(
        "/v1/auth/qr/poll", json={"qr_session_id": qr["qr_session_id"], "poll_secret": poll_secret, **body},
        headers=headers)


def _sign(env, claims, *, typ="aalai-qr+jwt", key=None, kid=None, algorithm="ES256") -> str:
    """A payload as this service would sign it, or with what the caller changes."""
    signer = env["app"].state.token_keys.signer()
    return jwt.encode(claims, signer.private_key if key is None else key, algorithm=algorithm,
                      headers={"typ": typ, "kid": kid or signer.kid})


def _touches(env) -> list:
    """The devices:touch calls identity gets from now on, as (identity, device)."""
    identity, calls = env["identity"], []
    touch = identity.touch_device

    def recording(identity_id, device):
        calls.append((identity_id, device))
        return touch(identity_id, device)

    identity.touch_device = recording
    return calls


def _qr_sessions_signed_in(env) -> list[dict]:
    return _rows(env, "select id from sessions where 'qr' = any(amr) order by created_at, id")


# The flow


def test_qr_full_flow_tokens_issued_once(env):
    c = env["client"]
    approver = env["sign_in"]()
    sub = approver["identity_id"]
    touches = _touches(env)
    resp = c.post("/v1/auth/qr/session", headers=BROWSER)
    assert resp.status_code == 201, resp.text
    assert resp.headers["cache-control"] == "no-store"
    qr = resp.json()
    assert set(qr) == CREATED_FIELDS and qr["expires_in"] == 120
    qrs = qr["qr_session_id"]
    assert is_valid_id(qrs, "qrs")
    assert SECRET.fullmatch(qr["nonce"]) and SECRET.fullmatch(qr["poll_secret"]) and qr["nonce"] != qr["poll_secret"]
    # The payload is signed with the token key, but typed and addressed for QR login only.
    signer = env["app"].state.token_keys.signer()
    assert jwt.get_unverified_header(qr["qr_payload"]) == {"alg": "ES256", "typ": "aalai-qr+jwt", "kid": signer.kid}
    claims = jwt.decode(qr["qr_payload"], signer.private_key.public_key(), algorithms=["ES256"], audience="aalai-qr")
    assert set(claims) == {"aud", "qrs", "nonce", "exp"}
    assert (claims["aud"], claims["qrs"], claims["nonce"]) == ("aalai-qr", qrs, qr["nonce"])
    # Only hashes of the secrets are kept, beside the requester's IP and user agent.
    [row] = _rows(env, "select * from qr_sessions")
    assert (row["nonce_hash"], row["poll_secret_hash"]) == (_sha256(qr["nonce"]), _sha256(qr["poll_secret"]))
    assert (row["id"], row["status"], row["client_id"], row["requester_ip"], row["requester_user_agent"]) == \
        (qrs, "pending", None, BROWSER_IP, BROWSER_UA)
    assert row["expires_at"] - row["created_at"] == timedelta(seconds=120)
    for value in (qr["nonce"], qr["poll_secret"], qr["qr_payload"]):
        assert value not in json.dumps(row, default=str)

    pending = _poll(env, qr)
    assert (pending.status_code, pending.json()) == (200, {"status": "pending"})
    assert pending.headers["cache-control"] == "no-store"
    assert _inspect(env, approver, qr["qr_payload"]).status_code == 200
    approved = _answer(env, approver, qr["qr_payload"])
    assert (approved.status_code, approved.json()) == (200, {"qr_session_id": qrs, "status": "approved"})
    assert touches == []  # nobody is signed in until the browser polls

    resp = _poll(env, qr)
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    body = resp.json()
    assert set(body) == TOKEN_FIELDS | {"status", "device_token"} and body["status"] == "approved"
    token = _claims(body["access_token"])
    assert (token["sub"], token["aalai_kind"], token["sid"], token["amr"]) == (sub, "user", body["session_id"], ["qr"])
    assert "client_id" not in token
    # A new session of the approver's, on a new device: the browser that asked, by its user agent.
    assert touches == [(sub, DeviceInfo(user_agent=BROWSER_UA))]
    device_id = env["identity"].devices[body["device_token"]]["device_id"]
    assert _rows(env, "select identity_id, device_id, client_id, amr, ip, user_agent from sessions where id = :id",
                 id=body["session_id"]) == [{"identity_id": sub, "device_id": device_id, "client_id": None,
                                             "amr": ["qr"], "ip": BROWSER_IP, "user_agent": BROWSER_UA}]
    [row] = _rows(env, "select status, approved_by, approver_session_id, issued_session_id, decided_at, consumed_at"
                       " from qr_sessions")
    assert (row["status"], row["approved_by"], row["approver_session_id"], row["issued_session_id"]) == \
        ("consumed", sub, approver["session_id"], body["session_id"])
    assert row["decided_at"] is not None and row["consumed_at"] is not None
    assert _events(env, "security.detected") == [
        {"kind": "new_device_login", "severity": "low", "session_id": body["session_id"]}]
    assert c.post("/v1/auth/token", json={"refresh_token": body["refresh_token"]}).status_code == 200

    # Once only: polling again, or answering again, gets nothing more.
    again = _poll(env, qr)
    assert (again.status_code, _code(again)) == (410, "qr_consumed")
    for refused in (_inspect(env, approver, qr["qr_payload"]), _answer(env, approver, qr["qr_payload"]),
                    _answer(env, approver, qr["qr_payload"], "deny")):
        assert (refused.status_code, _code(refused)) == (409, "qr_not_pending")
    assert _qr_sessions_signed_in(env) == [{"id": body["session_id"]}]

    # A browser app takes its refresh token as the cookie.
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    cookie = _poll(env, qr, refresh_delivery="cookie")
    assert cookie.status_code == 200, cookie.text
    assert set(cookie.json()) == (TOKEN_FIELDS - {"refresh_token"}) | {"status", "device_token"}
    assert cookie.headers["set-cookie"].startswith("aalai_rt=")


def test_qr_expires_after_120s_for_approve_and_poll(env):
    approver = env["sign_in"]()  # before the clock moves: access tokens are checked in real time
    early = _create(env)
    _later(env, 119)
    assert _poll(env, early).json() == {"status": "pending"}
    assert _inspect(env, approver, early["qr_payload"]).status_code == 200
    _later(env, 1)  # 120 s: the QR session has ended
    for refused in (_inspect(env, approver, early["qr_payload"]), _answer(env, approver, early["qr_payload"]),
                    _answer(env, approver, early["qr_payload"], "deny"), _poll(env, early)):
        assert (refused.status_code, _code(refused)) == (410, "qr_expired")
    assert _rows(env, "select status, approved_by, decided_at from qr_sessions") == [
        {"status": "expired", "approved_by": None, "decided_at": None}]

    late = _create(env)  # approved in time, but polled too late
    assert _answer(env, approver, late["qr_payload"]).status_code == 200
    _later(env, 120)
    for _ in range(2):
        refused = _poll(env, late)
        assert (refused.status_code, _code(refused)) == (410, "qr_expired")
    assert _rows(env, "select status, consumed_at, issued_session_id from qr_sessions where id = :id",
                 id=late["qr_session_id"]) == [{"status": "expired", "consumed_at": None, "issued_session_id": None}]
    assert _qr_sessions_signed_in(env) == []

    # Minutes later the payload itself has run out: it is no QR code of ours any more.
    _later(env, 300)
    assert _refusal(_answer(env, approver, late["qr_payload"])) == INVALID_QR
    assert _refusal(_inspect(env, approver, early["qr_payload"])) == INVALID_QR


def test_wrong_poll_secret_looks_like_unknown_session(env):
    approver = env["sign_in"]()
    qr, other = _create(env), _create(env)
    unknown = _refusal(_poll(env, {"qr_session_id": new_id("qrs"), "poll_secret": qr["poll_secret"]}))
    assert unknown[:2] == (404, "not_found")
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    almost = qr["poll_secret"][:-1] + ("A" if qr["poll_secret"][-1] != "A" else "B")
    for secret in (other["poll_secret"], almost, qr["nonce"], qr["poll_secret"] + "x", "", "x" * 600):
        assert _refusal(_poll(env, qr, secret=secret)) == unknown, secret
    for qr_session_id in (other["qr_session_id"], "", "nonsense", "qrs_" + "Z" * 27, new_id("ses")):
        assert _refusal(_poll(env, {"qr_session_id": qr_session_id, "poll_secret": qr["poll_secret"]})) == unknown
    # None of these used it up: the right secret still gets the tokens, once.
    assert _poll(env, qr).status_code == 200
    assert _poll(env, other).json() == {"status": "pending"}
    assert _code(_poll(env, qr)) == "qr_consumed"


def test_tampered_or_foreign_qr_payload_rejected(env):
    approver = env["sign_in"]()
    qr, other = _create(env), _create(env)
    claims = _claims(qr["qr_payload"])
    head, body, signature = qr["qr_payload"].split(".")
    flipped = base64.urlsafe_b64decode(signature + "==")
    flipped = base64.urlsafe_b64encode(flipped[:-1] + bytes([flipped[-1] ^ 1])).rstrip(b"=").decode()
    without = lambda claim: {k: v for k, v in claims.items() if k != claim}  # noqa: E731
    payloads = {
        "claims changed": ".".join([head, _b64json({**claims, "qrs": other["qr_session_id"]}), signature]),
        "signature changed": ".".join([head, body, flipped]),
        "foreign key": _sign(env, claims, key=ec.generate_private_key(ec.SECP256R1())),
        "unknown key id": _sign(env, claims, kid="not-a-key"),
        "typ JWT": _sign(env, claims, typ="JWT"),
        "typ of an access token": _sign(env, claims, typ="at+jwt"),
        "audience of access tokens": _sign(env, {**claims, "aud": "aalai-platform"}),
        "audience list": _sign(env, {**claims, "aud": ["aalai-qr"]}),
        "no audience": _sign(env, without("aud")),
        "expired": _sign(env, {**claims, "exp": int(env["clock"]()) - 1}),
        "no expiry": _sign(env, without("exp")),
        "nonce of another session": _sign(env, {**claims, "nonce": other["nonce"]}),
        "no nonce": _sign(env, without("nonce")),
        "unknown session": _sign(env, {**claims, "qrs": new_id("qrs")}),
        "not a session id": _sign(env, {**claims, "qrs": "nonsense"}),
        "no session": _sign(env, without("qrs")),
        "unsigned": jwt.encode(claims, None, algorithm="none", headers={"typ": "aalai-qr+jwt"}),
        "HMAC": _sign(env, claims, key="a shared secret of thirty-two bytes", algorithm="HS256"),
        "an access token": approver["access_token"],
        "empty": "",
        "not a JWS": "not.a.jws",
        "far too long": "a" * 5000,
    }
    for name, payload in payloads.items():
        for refused in (_inspect(env, approver, payload), _answer(env, approver, payload),
                        _answer(env, approver, payload, "deny")):
            assert _refusal(refused) == INVALID_QR, name
    assert {r["status"] for r in _rows(env, "select status from qr_sessions")} == {"pending"}
    # Nothing was answered: the real payloads still are.
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    assert _answer(env, approver, other["qr_payload"], "deny").status_code == 200


def test_inspect_shows_requester_context_and_no_secrets(env):
    approver = env["sign_in"]()
    qr = _create(env)
    resp = _inspect(env, approver, qr["qr_payload"])
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    shown = resp.json()
    assert set(shown) == {"qr_session_id", "app", "browser", "ip", "created_at", "expires_at"}
    assert (shown["qr_session_id"], shown["app"], shown["browser"], shown["ip"]) == \
        (qr["qr_session_id"], "AALAI Access", "Firefox on Linux", BROWSER_IP)
    created, expires = datetime.fromisoformat(shown["created_at"]), datetime.fromisoformat(shown["expires_at"])
    assert created.tzinfo is not None and expires - created == timedelta(seconds=120)
    for value in (qr["nonce"], qr["poll_secret"], qr["qr_payload"], BROWSER_UA, "Gecko"):
        assert value not in resp.text  # a summary of the browser, never its user agent
    # Looking answers nothing: the browser still waits.
    assert _poll(env, qr).json() == {"status": "pending"}

    shop = env["identity"].add_client(name="Asha's Bakery")
    asked = _create(env, client_id=shop["client_id"])
    assert _inspect(env, approver, asked["qr_payload"]).json()["app"] == "Asha's Bakery"

    for user_agent, browser in [
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0"
         " Safari/537.36", "Chrome on Windows"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0"
         " Safari/537.36 Edg/126.0.0.0", "Edge on Windows"),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5"
         " Safari/605.1.15", "Safari on macOS"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)"
         " Version/17.5 Mobile/15E148 Safari/604.1", "Safari on iOS"),
        ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile"
         " Safari/537.36", "Chrome on Android"),
        ("curl/8.5.0", "Unknown browser"),
        ("<script>alert(1)</script>", "Unknown browser"),
    ]:
        asked = _create(env, headers={"User-Agent": user_agent})
        assert _inspect(env, approver, asked["qr_payload"]).json()["browser"] == browser, user_agent


def test_deny_then_poll_reports_denied(env):
    approver = env["sign_in"]()
    sub = approver["identity_id"]
    touches = _touches(env)
    qr = _create(env)
    denied = _answer(env, approver, qr["qr_payload"], "deny")
    assert (denied.status_code, denied.json()) == (200, {"qr_session_id": qr["qr_session_id"], "status": "denied"})
    for _ in range(2):
        resp = _poll(env, qr)
        assert (resp.status_code, resp.json()) == (200, {"status": "denied"})
        assert resp.headers["cache-control"] == "no-store"
    for refused in (_answer(env, approver, qr["qr_payload"]), _answer(env, approver, qr["qr_payload"], "deny"),
                    _inspect(env, approver, qr["qr_payload"])):
        assert (refused.status_code, _code(refused)) == (409, "qr_not_pending")
    _later(env, 121)
    assert _poll(env, qr).json() == {"status": "denied"}  # the answer outlasts the QR session
    [row] = _rows(env, "select status, approved_by, approver_session_id, decided_at, consumed_at, issued_session_id"
                       " from qr_sessions")
    assert (row["status"], row["approved_by"], row["approver_session_id"]) == ("denied", sub, approver["session_id"])
    assert row["decided_at"] is not None and (row["consumed_at"], row["issued_session_id"]) == (None, None)
    assert touches == [] and _qr_sessions_signed_in(env) == []


def test_concurrent_poll_issues_once(env, monkeypatch):
    app, racers = env["app"], 10
    approver = env["sign_in"]()
    touches = _touches(env)
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    store, meeting = app.state.qr, threading.Barrier(racers)
    consume = store.consume

    def gated(*args, **kwargs):  # every poll has found the session approved before any of them consumes it
        meeting.wait(10)
        return consume(*args, **kwargs)

    monkeypatch.setattr(store, "consume", gated)
    results, lock = [], threading.Lock()

    def run():
        resp = _poll(env, qr, client=TestClient(app, raise_server_exceptions=False))
        with lock:
            results.append(resp)

    threads = [threading.Thread(target=run) for _ in range(racers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert sorted(r.status_code for r in results) == [200] + [410] * (racers - 1), [r.text for r in results]
    assert {_code(r) for r in results if r.status_code == 410} == {"qr_consumed"}
    [won] = [r.json() for r in results if r.status_code == 200]
    assert _qr_sessions_signed_in(env) == [{"id": won["session_id"]}]
    assert len(touches) == 1
    assert _rows(env, "select status, issued_session_id from qr_sessions") == [
        {"status": "consumed", "issued_session_id": won["session_id"]}]
    assert len(_audits(env, "auth.qr.tokens_issued")) == len(_audits(env, "auth.login.succeeded")) == 1


def test_qr_payload_rejected_as_access_token(env):
    c = env["client"]
    approver = env["sign_in"]()
    payload = _create(env)["qr_payload"]
    for resp in (c.get("/v1/auth/sessions", headers=_bearer(payload)),
                 c.post("/v1/auth/qr/inspect", json={"qr_payload": payload}, headers=_bearer(payload)),
                 c.post("/v1/auth/logout", headers=_bearer(payload))):
        assert (resp.status_code, _code(resp)) == (401, "invalid_token")
    # The worst case: a verifier that trusts the very key that signed it, as every service does.
    assert jwt.get_unverified_header(payload)["kid"] == env["app"].state.token_keys.signer().kid
    with pytest.raises(Unauthorized) as refused:
        env["app"].state.verifier.verify(payload)
    assert refused.value.code == "invalid_token"
    assert {"iss", "sub", "iat"}.isdisjoint(_claims(payload)) and _claims(payload)["aud"] == "aalai-qr"
    # An access token from that key is taken.
    assert c.get("/v1/auth/sessions", headers=approver["auth"]).status_code == 200


def test_qr_actions_audited(env, caplog):
    caplog.set_level(logging.DEBUG)
    approver = env["sign_in"]()
    sub = approver["identity_id"]
    approved, denied = _create(env), _create(env)
    assert _inspect(env, approver, approved["qr_payload"]).status_code == 200
    assert _answer(env, approver, approved["qr_payload"]).status_code == 200
    assert _answer(env, approver, denied["qr_payload"], "deny").status_code == 200
    assert _poll(env, approved, secret="not the secret").status_code == 404
    body = _poll(env, approved).json()
    assert _poll(env, denied).json() == {"status": "denied"}
    assert _code(_poll(env, approved)) == "qr_consumed"
    assert _code(_answer(env, approver, approved["qr_payload"][:-2])) == "invalid_qr"

    a, d = approved["qr_session_id"], denied["qr_session_id"]
    assert _audits(env, "auth.qr.session_created") == [
        (None, "anonymous", "qr_session", a, "success", None, {}),
        (None, "anonymous", "qr_session", d, "success", None, {})]
    assert _audits(env, "auth.qr.approved") == [(sub, "user", "qr_session", a, "success", None, {})]
    assert _audits(env, "auth.qr.denied") == [(sub, "user", "qr_session", d, "success", None, {})]
    assert _audits(env, "auth.qr.tokens_issued") == [(sub, "user", "qr_session", a, "success", None, {})]
    assert _audits(env, "auth.login.succeeded") == [
        (sub, "user", "session", body["session_id"], "success", None, {"method": "qr"})]
    device_id = env["identity"].devices[body["device_token"]]["device_id"]
    assert _logins(env) == [{"identity_id": sub, "method": "qr", "result": "success", "reason": None,
                             "device_id": device_id, "ip": BROWSER_IP, "user_agent": BROWSER_UA}]

    # No secret anywhere it could leak.
    outbox = json.dumps(_rows(env, "select type, subject, data from event_outbox"), default=str)
    logins = json.dumps(_rows(env, "select * from login_events"), default=str)
    secrets = [value for qr in (approved, denied) for value in (qr["nonce"], qr["poll_secret"], qr["qr_payload"])]
    secrets += [body["refresh_token"], body["device_token"]]
    for where in (outbox, logins, caplog.text):
        for value in secrets:
            assert value not in where
    # The requester's IP and user agent are only in the records of their own requests, as every request's are.
    records = _events(env, "audit.recorded")
    for record in records:
        assert record["resource_id"] is None or record["resource_id"][:4] in ("qrs_", "ses_")
        rest = json.dumps({k: v for k, v in record.items() if k not in ("ip", "user_agent")})
        for value in (BROWSER_IP, BROWSER_UA):
            assert value not in rest
        assert sub not in json.dumps(record["details"])
    for record in records:
        if record["action"] in ("auth.qr.approved", "auth.qr.denied", "http.POST /v1/auth/qr/inspect"):
            assert (record["ip"], record["user_agent"]) == (PHONE_IP, PHONE_UA)
    others = json.dumps(_rows(env, "select data from event_outbox where type <> 'audit.recorded'"), default=str)
    for value in (BROWSER_IP, BROWSER_UA):
        assert value not in others and value not in caplog.text


# Who may ask, and who may answer


def test_unknown_client_id_rejected(env):
    c, identity = env["client"], env["identity"]
    approver = env["sign_in"]()
    agent_id = new_id("agt")
    identity.clients[agent_id] = {"client_id": agent_id, "kind": "agent", "status": "active", "name": "Helper",
                                  "client_type": "confidential", "redirect_uris": [], "jwks": [],
                                  "trust_level": "unverified"}
    closed = identity.add_client(name="Closed shop")
    identity.clients[closed["client_id"]]["status"] = "suspended"
    for client_id in (new_id("app"), "nonsense", "", approver["identity_id"], agent_id, closed["client_id"]):
        resp = c.post("/v1/auth/qr/session", json={"client_id": client_id}, headers=BROWSER)
        assert (resp.status_code, _code(resp)) == (400, "invalid_client"), client_id
    assert _rows(env, "select 1 from qr_sessions") == [] and _audits(env, "auth.qr.session_created") == []

    # A known application: the person is shown its name, and the session is that application's.
    shop = identity.add_client(name="Asha's Bakery")
    qr = _create(env, client_id=shop["client_id"])
    assert _rows(env, "select client_id from qr_sessions") == [{"client_id": shop["client_id"]}]
    assert _inspect(env, approver, qr["qr_payload"]).json()["app"] == "Asha's Bakery"
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    body = _poll(env, qr).json()
    token = _claims(body["access_token"])
    assert (token["client_id"], token["azp"], token["amr"]) == (shop["client_id"], shop["client_id"], ["qr"])
    assert _rows(env, "select client_id from sessions where id = :id", id=body["session_id"]) == [
        {"client_id": shop["client_id"]}]
    # Its refresh token is bound to that application: AALAI's own refresh does not take it.
    refused = c.post("/v1/auth/token", json={"refresh_token": body["refresh_token"]})
    assert (refused.status_code, _code(refused)) == (401, "invalid_refresh_token")

    identity.down = True
    resp = c.post("/v1/auth/qr/session", json={"client_id": shop["client_id"]})
    assert (resp.status_code, _code(resp)) == (503, "identity_unavailable")
    assert _create(env)["expires_in"] == 120  # AALAI's own sign-in asks identity nothing


def _qr_signed_in(env, approver, **create) -> dict:
    """The tokens of a QR sign-in that ``approver`` approved."""
    qr = _create(env, **create)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    resp = _poll(env, qr)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _expiry(env, session_id: str):
    return _rows(env, "select expires_at from sessions where id = :id", id=session_id)[0]["expires_at"]


def test_application_bound_token_is_not_a_direct_user(env):
    c = env["client"]
    approver = env["sign_in"]()
    shop = env["identity"].add_client(name="Asha's Bakery")
    bound = _qr_signed_in(env, approver, client_id=shop["client_id"])
    assert _claims(bound["access_token"])["client_id"] == shop["client_id"]
    application = {"auth": _bearer(bound["access_token"])}  # the person's, but issued to the application
    qr = _create(env)  # a sign-in to AALAI itself, which the application must not approve
    for refused in (_inspect(env, application, qr["qr_payload"]), _answer(env, application, qr["qr_payload"]),
                    _answer(env, application, qr["qr_payload"], "deny")):
        assert (refused.status_code, _code(refused)) == (403, "user_required")
    for method, path in (("POST", "/v1/auth/totp/enroll"), ("POST", "/v1/auth/passkeys/register/options"),
                         ("POST", "/v1/auth/recovery-codes"), ("GET", "/v1/auth/authenticators")):
        refused = c.request(method, path, headers=application["auth"])
        assert (refused.status_code, _code(refused)) == (403, "user_required"), path
    assert _poll(env, qr).json() == {"status": "pending"}
    assert _rows(env, "select 1 from authenticators") == []
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200  # the person's own token may


def test_qr_session_lifetime_capped_by_approver(env):
    approver = env["sign_in"]()
    ends = env["now"]() + timedelta(hours=1)  # the approver's session has an hour left
    with env["db"].transaction() as conn:
        conn.execute(text("update sessions set expires_at = :ends where id = :id"),
                     {"ends": ends, "id": approver["session_id"]})
    born = _qr_signed_in(env, approver)
    assert _expiry(env, born["session_id"]) == ends
    assert {r["expires_at"] <= ends for r in _rows(env, "select expires_at from refresh_tokens where session_id = :id",
                                                    id=born["session_id"])} == {True}
    # A QR-born session approving the next QR code passes on no more than it has.
    chained = _qr_signed_in(env, {"auth": _bearer(born["access_token"])})
    assert _expiry(env, chained["session_id"]) == ends
    assert _claims(chained["access_token"])["amr"] == ["qr"]
    # Without that cap a session lasts session_max_age_s.
    fresh = env["sign_in"]()
    assert _expiry(env, fresh["session_id"]) > ends + timedelta(days=89)


def test_qr_session_cannot_add_first_factor(env):
    c = env["client"]
    approver = env["sign_in"]()  # just signed in, with no second factor
    born = _qr_signed_in(env, approver)
    auth = _bearer(born["access_token"])
    for path, body in (("/v1/auth/totp/enroll", None), ("/v1/auth/recovery-codes", None),
                       ("/v1/auth/passkeys/register/options", None),
                       ("/v1/auth/passkeys/register/verify", {"credential": {}})):
        refused = c.post(path, json=body, headers=auth)
        assert (refused.status_code, _code(refused)) == (403, "reauthentication_required"), path
    assert _rows(env, "select 1 from authenticators") == []
    # No factor was proved on that browser; the approver's own fresh sign-in may add one.
    assert c.post("/v1/auth/totp/enroll", headers=approver["auth"]).status_code == 201


def test_approver_signed_out_before_poll_issues_nothing(env):
    c, kv = env["client"], env["kv"]
    touches = _touches(env)

    def refused_poll(qr) -> None:
        for _ in range(2):
            resp = _poll(env, qr)
            assert _refusal(resp) == (410, "qr_expired", "This QR code has expired; show a new one", {})
        assert _rows(env, "select status, consumed_at, issued_session_id from qr_sessions where id = :id",
                     id=qr["qr_session_id"]) == [{"status": "expired", "consumed_at": None, "issued_session_id": None}]

    # Signed out everywhere after approving.
    approver = env["sign_in"]()
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    resp = c.post("/v1/auth/sessions:revoke-all", json={"except_current": False}, headers=approver["auth"])
    assert resp.json() == {"revoked": 1}
    refused_poll(qr)
    # Revoked in the shared store, before the database knows.
    approver = env["sign_in"]()
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    env["app"].state.revocations.revoke(approver["session_id"])
    refused_poll(qr)
    # Revoked in the database only.
    approver = env["sign_in"]()
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    with env["db"].transaction() as conn:
        conn.execute(text("update sessions set revoked_at = :now where id = :id"),
                     {"now": env["now"](), "id": approver["session_id"]})
    refused_poll(qr)
    # Its session ran out.
    approver = env["sign_in"]()
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    with env["db"].transaction() as conn:
        conn.execute(text("update sessions set expires_at = :now where id = :id"),
                     {"now": env["now"](), "id": approver["session_id"]})
    refused_poll(qr)
    assert touches == [] and _qr_sessions_signed_in(env) == []
    assert _audits(env, "auth.qr.tokens_issued") == [] and _audits(env, "auth.login.succeeded") == []

    # The store cannot be read: 503, and nothing is used up.
    approver = env["sign_in"]()
    qr = _create(env)
    assert _answer(env, approver, qr["qr_payload"]).status_code == 200
    kv.reads_down = True
    resp = _poll(env, qr)
    assert (resp.status_code, _code(resp)) == (503, "session_store_unavailable")
    kv.reads_down = False
    assert _poll(env, qr).status_code == 200


def test_only_a_direct_user_may_inspect_or_approve(env):
    c = env["client"]
    person = env["sign_in"]()
    agent = env["sign_in"](new_id("agt"))
    application = env["sign_in"](new_id("app"))
    delegated = env["app"].state.issuer.access_token(sub=person["identity_id"], kind="user", sid=person["session_id"],
                                                    act=agent["identity_id"], amr=["otp"])
    qr = _create(env)
    calls = [("/v1/auth/qr/inspect", {"qr_payload": qr["qr_payload"]}),
             ("/v1/auth/qr/approve", {"qr_payload": qr["qr_payload"], "decision": "approve"}),
             ("/v1/auth/qr/approve", {"qr_payload": qr["qr_payload"], "decision": "deny"})]
    for path, body in calls:
        resp = c.post(path, json=body)
        assert (resp.status_code, _code(resp)) == (401, "unauthenticated")
        for auth in (agent["auth"], application["auth"], _bearer(delegated)):
            resp = c.post(path, json=body, headers=auth)
            assert (resp.status_code, _code(resp)) == (403, "user_required"), (path, auth)
    assert _poll(env, qr).json() == {"status": "pending"}
    assert _audits(env, "auth.qr.approved") == _audits(env, "auth.qr.denied") == []
    assert _answer(env, person, qr["qr_payload"]).status_code == 200
