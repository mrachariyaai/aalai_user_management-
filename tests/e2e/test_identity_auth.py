"""Cross-service: identity and authentication, used as a client would use them, through the gateway."""
import importlib.util
import sys
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from jwt.algorithms import ECAlgorithm
from sqlalchemy import text

from aalai_common.config import REPO_ROOT
from aalai_common.ids import new_ulid

pytestmark = pytest.mark.e2e

AUTH_TESTS = REPO_ROOT / "services" / "authentication" / "tests"
RP_ID, ORIGIN = "localhost", "http://localhost:3100"  # AALAI Access
PHONE_UA = "E2EPhone/1.0"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
PERSONAL_FIELDS = ("actor_id", "on_behalf_of", "ip", "user_agent")


def _load(name: str):
    """A test helper of the authentication service, loaded by path: it is not an installed package."""
    spec = importlib.util.spec_from_file_location(f"e2e_{name}", AUTH_TESTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SoftAuthenticator = _load("soft_authenticator").SoftAuthenticator
pkce = _load("oauth_helpers").pkce


@pytest.fixture
def gateway(platform):
    with httpx.Client(base_url=platform.url("gateway"), timeout=10) as client:
        yield client


def _poll(fn, timeout_s=10.0, interval_s=0.2):
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if result or time.monotonic() > deadline:
            return result
        time.sleep(interval_s)


def _ok(resp, status=200):
    assert resp.status_code == status, f"{resp.request.method} {resp.request.url}: {resp.status_code} {resp.text}"
    return resp.json() if resp.content else None


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def _claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def _register(gateway) -> dict:
    """A new person: a one-time code to a synthetic address, then registration."""
    email = f"e2e-{new_ulid().lower()}@example.test"
    headers = {"User-Agent": PHONE_UA}
    otp_id = _ok(gateway.post("/v1/auth/otp/send", headers=headers,
                              json={"channel": "email", "destination": email, "purpose": "signin"}), 202)["otp_id"]
    code = _ok(gateway.post("/v1/auth/dev/inbox", json={"destination": email}))["codes"][0]["code"]
    verified = _ok(gateway.post("/v1/auth/otp/verify", headers=headers, json={"otp_id": otp_id, "code": code}))
    registered = _ok(gateway.post("/v1/users/register", headers=headers, json={
        "registration_token": verified["registration_token"], "accept_terms": True}), 201)
    return {**registered, "email": email, "otp_id": otp_id, "auth": _bearer(registered["access_token"])}


def _qr_sign_in(gateway, person: dict) -> tuple[dict, dict]:
    """A browser signs in by showing a QR code that ``person`` approves: ``(tokens, what the poll needs)``."""
    browser, phone = {"User-Agent": BROWSER_UA}, {**person["auth"], "User-Agent": PHONE_UA}
    created = _ok(gateway.post("/v1/auth/qr/session", headers=browser), 201)
    poll = {"qr_session_id": created["qr_session_id"], "poll_secret": created["poll_secret"]}
    assert _ok(gateway.post("/v1/auth/qr/poll", headers=browser, json=poll)) == {"status": "pending"}
    shown = _ok(gateway.post("/v1/auth/qr/inspect", headers=phone, json={"qr_payload": created["qr_payload"]}))
    assert shown["app"] == "AALAI Access" and "Firefox" in str(shown["browser"])
    answered = _ok(gateway.post("/v1/auth/qr/approve", headers=phone,
                                json={"qr_payload": created["qr_payload"], "decision": "approve"}))
    assert answered["status"] == "approved"
    tokens = _ok(gateway.post("/v1/auth/qr/poll", headers=browser, json=poll))
    assert tokens["status"] == "approved"
    return tokens, poll


def test_register_with_otp_and_read_identity(platform, gateway):
    person = _register(gateway)
    assert person["refresh_token"] and person["session_id"] and person["device_token"]

    me = _ok(gateway.get("/v1/identity/me", headers=person["auth"]))
    assert (me["id"], me["did"], me["kind"], me["status"]) == (person["aalai_id"], person["did"], "user", "active")
    assert me["did"].startswith("did:web:")
    [identifier] = me["identifiers"]
    assert identifier["type"] == "email" and identifier["masked"] != person["email"]
    assert "*" in identifier["masked"] and identifier["masked"].endswith("@example.test")

    pseudonym = _ok(httpx.post(platform.url("identity") + "/internal/v1/pseudonyms:compute",
                               headers=platform.service_headers("audit", "identity"),
                               json={"identity_ids": [me["id"]]}, timeout=10))["pseudonyms"][me["id"]]
    wanted = {"auth.otp.sent": ("resource_id", person["otp_id"]),
              "auth.user.registered": ("resource_id", person["session_id"]),
              "identity.created": ("subject_pseudonym", pseudonym)}

    def chain_rows():
        found = {}
        with platform.db("audit").transaction() as c:
            for action, (column, value) in wanted.items():
                row = c.execute(text(f"select * from audit_events where action = :a and {column} = :v"),
                                {"a": action, "v": value}).mappings().first()
                if row is None:
                    return None
                found[action] = dict(row)
        return found

    rows = _poll(chain_rows)
    assert rows, f"not every record reached the audit chain: {sorted(wanted)}"
    with platform.db("audit").transaction() as c:
        side = {r["seq"]: dict(r) for r in c.execute(
            text("select * from audit_personal where seq = any(:s)"),
            {"s": [r["seq"] for r in rows.values()]}).mappings()}
        acted = [dict(r) for r in c.execute(text(
            "select e.* from audit_events e join audit_personal p using (seq) where p.actor_id = :id"),
            {"id": me["id"]}).mappings()]
    assert acted
    for row in [*rows.values(), *acted]:  # the append-only chain holds nothing personal about the person
        assert [row[f] for f in PERSONAL_FIELDS] == [None] * 4, row
        assert row["personal_digest"]
        assert me["id"] not in str(row) and person["email"] not in str(row)
    registered = side[rows["auth.user.registered"]["seq"]]
    assert (registered["actor_id"], registered["ip"], registered["user_agent"]) == (me["id"], "127.0.0.1", PHONE_UA)

    verdict = _ok(httpx.get(platform.url("audit") + "/internal/v1/audit/verify",
                            headers=platform.service_headers("authentication", "audit"), timeout=10))
    assert verdict["ok"] is True and verdict["personal_ok"] is True
    assert verdict["checked"] >= 3 and verdict["personal_checked"] >= 3


def test_logout_denies_next_request_everywhere(gateway):
    person = _register(gateway)
    # One route of each service that checks a person's token.
    paths = ["/v1/identity/me", "/v1/audit/events", "/v1/auth/sessions", "/v1/oauth/userinfo", "/v1/users/me"]
    for path in paths:
        _ok(gateway.get(path, headers=person["auth"]))

    _ok(gateway.post("/v1/auth/logout", headers=person["auth"]), 204)
    signed_out = time.monotonic()
    first, *others = paths
    resp = gateway.get(first, headers=person["auth"])  # the next request, with no retry
    elapsed = time.monotonic() - signed_out
    assert (resp.status_code, resp.json()["error"]["code"]) == (401, "session_revoked"), f"{first}: {resp.text}"
    print(f"\nTIMING logout -> 401 on {first}: {elapsed * 1000:.0f} ms")
    assert elapsed < 1.0  # the sign-out holds at once; the other services are checked without a clock
    for path in others:
        resp = gateway.get(path, headers=person["auth"])  # each service's next request, with no retry
        assert (resp.status_code, resp.json()["error"]["code"]) == (401, "session_revoked"), f"{path}: {resp.text}"
    refreshed = gateway.post("/v1/auth/token", json={"refresh_token": person["refresh_token"]})
    assert refreshed.status_code == 401, refreshed.text


def test_device_revocation_signs_out_that_device(platform, gateway):
    person = _register(gateway)
    browser, _ = _qr_sign_in(gateway, person)  # a second device of the same person
    browser_auth = _bearer(browser["access_token"])
    _ok(gateway.get("/v1/identity/me", headers=browser_auth))
    sessions = {s["id"]: s for s in _ok(gateway.get("/v1/auth/sessions", headers=person["auth"]))}
    device_id = sessions[browser["session_id"]]["device_id"]
    assert device_id != sessions[person["session_id"]]["device_id"]
    assert len(_ok(gateway.get("/v1/identity/me/devices", headers=person["auth"]))) == 2

    _ok(gateway.delete(f"/v1/identity/me/devices/{device_id}", headers=person["auth"]), 204)
    removed = time.monotonic()
    assert _poll(lambda: gateway.get("/v1/identity/me", headers=browser_auth).status_code == 401, timeout_s=10), \
        f"the revoked device is still signed in:\n{platform.log_tail('events')}\n{platform.log_tail('authentication')}"
    elapsed = time.monotonic() - removed
    print(f"\nTIMING device revocation -> 401: {elapsed * 1000:.0f} ms")
    assert elapsed < 10.0

    refreshed = gateway.post("/v1/auth/token", json={"refresh_token": browser["refresh_token"]})
    assert refreshed.status_code == 401, refreshed.text
    _ok(gateway.get("/v1/identity/me", headers=person["auth"]))  # the other device stays signed in
    with platform.db("authentication").transaction() as c:  # it was the event that ended the session
        reason = c.execute(text("select revoke_reason from sessions where id = :id"),
                           {"id": browser["session_id"]}).scalar()
    assert reason == "device_revoked"


def test_qr_login_end_to_end(gateway):
    person = _register(gateway)
    tokens, poll = _qr_sign_in(gateway, person)
    assert tokens["session_id"] != person["session_id"] and tokens["device_token"]
    assert _claims(tokens["access_token"])["amr"] == ["qr"]
    me = _ok(gateway.get("/v1/identity/me", headers=_bearer(tokens["access_token"])))
    assert (me["id"], me["did"]) == (person["aalai_id"], person["did"])
    again = gateway.post("/v1/auth/qr/poll", json=poll)
    assert (again.status_code, again.json()["error"]["code"]) == (410, "qr_consumed")


def test_two_applications_get_same_aalai_id_and_did(platform, gateway):
    person = _register(gateway)
    me = _ok(gateway.get("/v1/identity/me", headers=person["auth"]))
    discovery = _ok(gateway.get("/.well-known/openid-configuration"))
    assert discovery["issuer"] == platform.url("gateway")
    keys = {k["kid"]: ECAlgorithm.from_jwk(k) for k in _ok(gateway.get("/.well-known/jwks.json"))["keys"]}

    def sign_in(name: str, redirect_uri: str) -> tuple[str, dict, dict]:
        client_id = _ok(gateway.post("/v1/applications", headers=person["auth"], json={
            "name": name, "client_type": "public", "redirect_uris": [redirect_uri]}), 201)["client_id"]
        verifier, challenge = pkce()
        redirect = _ok(gateway.post("/v1/oauth/authorize", headers=person["auth"], json={
            "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": "openid",
            "state": "state-" + name, "nonce": "nonce-" + name, "code_challenge": challenge,
            "code_challenge_method": "S256"}))["redirect_to"]
        answer = parse_qs(urlsplit(redirect).query)
        assert redirect.startswith(redirect_uri) and answer["state"] == ["state-" + name]
        tokens = _ok(gateway.post("/v1/oauth/token", data={
            "grant_type": "authorization_code", "code": answer["code"][0], "redirect_uri": redirect_uri,
            "client_id": client_id, "code_verifier": verifier}))
        key = keys[jwt.get_unverified_header(tokens["id_token"])["kid"]]
        id_token = jwt.decode(tokens["id_token"], key, algorithms=["ES256"], audience=client_id,
                              issuer=discovery["issuer"])
        assert id_token["nonce"] == "nonce-" + name
        userinfo = _ok(gateway.get("/v1/oauth/userinfo", headers=_bearer(tokens["access_token"])))
        return client_id, id_token, userinfo

    first = sign_in("e2e-one", "http://localhost:4001/callback")
    second = sign_in("e2e-two", "http://localhost:4002/callback")
    assert first[0] != second[0]
    for _, id_token, userinfo in (first, second):
        assert (id_token["sub"], id_token["aalai_did"]) == (me["id"], me["did"])
        assert userinfo == {"sub": me["id"], "aalai_did": me["did"]}


def test_passkey_registration_and_login_through_gateway(gateway):
    person = _register(gateway)
    origin = {"Origin": ORIGIN}
    preflight = gateway.options("/v1/auth/passkeys/login/verify", headers={
        **origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"})
    assert preflight.status_code == 200 and preflight.headers["access-control-allow-origin"] == ORIGIN
    authenticator = SoftAuthenticator(RP_ID, ORIGIN)

    options = _ok(gateway.post("/v1/auth/passkeys/register/options", headers={**person["auth"], **origin}))
    registered = _ok(gateway.post("/v1/auth/passkeys/register/verify", headers={**person["auth"], **origin},
                                  json={"credential": authenticator.create(options), "name": "E2E passkey"}), 201)

    challenge = _ok(gateway.post("/v1/auth/passkeys/login/options", headers=origin))
    resp = gateway.post("/v1/auth/passkeys/login/verify", headers=origin, json={
        "challenge_id": challenge["challenge_id"], "credential": authenticator.get(challenge["options"])})
    tokens = _ok(resp)
    assert resp.headers["access-control-allow-origin"] == ORIGIN
    assert _claims(tokens["access_token"])["amr"] == ["passkey", "mfa"]
    me = _ok(gateway.get("/v1/identity/me", headers=_bearer(tokens["access_token"])))
    assert (me["id"], me["did"]) == (person["aalai_id"], person["did"])
    held = _ok(gateway.get("/v1/auth/authenticators", headers=_bearer(tokens["access_token"])))
    assert [p["id"] for p in held["passkeys"]] == [registered["authenticator_id"]]
