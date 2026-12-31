"""Signing keys and JWKS, discovery, access tokens, sessions and refresh-token rotation."""
import base64
import hashlib
import json
import logging
import os
import stat
import threading
import time
from datetime import timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm
from sqlalchemy import text

from aalai_authentication.identity_client import DeviceInfo, HttpIdentityClient
from aalai_authentication.keys import NEW_KEY_DELAY_S, TokenKeys
from aalai_authentication.main import sweeper_loop
from aalai_authentication.responses import token_response
from aalai_authentication.sessions import rotate
from aalai_authentication.settings import PORTAL_ORIGINS, AuthSettings
from aalai_common.access import unclassified_routes
from aalai_common.config import ServiceDirectory
from aalai_common.context import RequestContext
from aalai_common.errors import AalaiError, ServiceUnavailable
from aalai_common.events import make_event
from aalai_common.ids import is_valid_id, new_id
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner
from aalai_common.testing import TestIssuer
from aalai_common.tokens import JwksCache, Principal, SessionRevocations, TokenVerifier
from aalai_common.uow import unit_of_work

DAY = 86400
# The access-token claims of the plan's Global Constraints, and nothing else.
ACCESS_TOKEN_CLAIMS = {"iss", "aud", "sub", "iat", "exp", "jti", "aalai_kind", "sid", "scope", "client_id",
                       "azp", "act", "amr"}
SESSION_FIELDS = {"id", "device_id", "client_id", "amr", "ip", "user_agent", "created_at", "last_seen_at",
                  "expires_at", "current"}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _rows(env, sql, **params):
    with env["db"].transaction() as c:
        return c.execute(text(sql), params).mappings().all()


def _events(env, type: str) -> list[dict]:
    return [r["data"] for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _audits(env, action: str) -> list[dict]:
    return [a for a in _events(env, "audit.recorded") if a["action"] == action]


def _session(env, session_id: str):
    [row] = _rows(env, "select * from sessions where id = :id", id=session_id)
    return row


def _refresh(env, token: str | None = None, client: TestClient | None = None):
    return (client or env["client"]).post("/v1/auth/token",
                                          json={"refresh_token": token} if token is not None else None)


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def _code(resp) -> str:
    return resp.json()["error"]["code"]


def _revoked(env, session_id: str) -> bool:
    return SessionRevocations(env["kv"]).is_revoked(session_id)


def _deliver(env, event, caller: str = "events"):
    return env["client"].post("/internal/v1/events", json={"event": event.model_dump(mode="json")},
                              headers=env["service_auth"](caller))


def _cookie(resp) -> dict:
    """The ``aalai_rt`` Set-Cookie header (of an HTTP or a Starlette response) as {"value", attribute: value}."""
    headers = resp.headers
    [header] = headers.get_list("set-cookie") if hasattr(headers, "get_list") else headers.getlist("set-cookie")
    first, *attributes = [part.strip() for part in header.split(";")]
    name, _, value = first.partition("=")
    assert name == "aalai_rt"
    parsed = {"value": value}
    for attribute in attributes:
        key, sep, val = attribute.partition("=")
        parsed[key.lower()] = val if sep else True
    return parsed


def _pem() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _platform_verifier(env, kv=None) -> TokenVerifier:
    """How every other service checks these tokens: the published JWKS and the shared revocations."""
    client = env["client"]
    return TokenVerifier(env["settings"].auth_issuer, "aalai-platform",
                         JwksCache(lambda: client.get("/.well-known/jwks.json").json()),
                         SessionRevocations(kv if kv is not None else env["kv"]))


# Keys, JWKS and discovery


def test_jwks_and_discovery_published(env):
    c = env["client"]
    forged = {"Host": "evil.example", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http"}
    jwks = c.get("/.well-known/jwks.json", headers=forged)
    assert jwks.status_code == 200
    [key] = jwks.json()["keys"]
    assert set(key) == {"kty", "crv", "x", "y", "kid", "use", "alg"}  # never "d"
    assert (key["kty"], key["crv"], key["use"], key["alg"]) == ("EC", "P-256", "sig", "ES256")
    members = json.dumps({k: key[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    assert key["kid"] == _b64(hashlib.sha256(members.encode()).digest())  # RFC 7638 thumbprint

    issuer = env["settings"].auth_issuer
    doc = c.get("/.well-known/openid-configuration", headers=forged)
    assert doc.status_code == 200
    assert doc.json() == {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/v1/oauth/authorize",
        "token_endpoint": issuer + "/v1/oauth/token",
        "userinfo_endpoint": issuer + "/v1/oauth/userinfo",
        "jwks_uri": issuer + "/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid"],
        "claims_supported": ["iss", "sub", "aud", "azp", "exp", "iat", "auth_time", "nonce", "amr", "sid",
                             "aalai_did"],
    }


def test_signing_keys_are_created_once_and_a_new_key_signs_only_after_330_s(env):
    key_dir = env["settings"].keys_dir / "authentication" / "token-signing"
    [first] = key_dir.glob("*.key.pem")
    assert stat.S_IMODE(first.stat().st_mode) == 0o600
    original = first.read_bytes()
    assert TokenKeys.load_or_create(key_dir).jwks() == env["app"].state.token_keys.jwks()  # a restart
    assert first.read_bytes() == original and list(key_dir.glob("*.key.pem")) == [first]

    old = time.time() - 3600
    os.utime(first, (old, old))
    now = [time.time()]
    keys = TokenKeys.load_or_create(key_dir, clock=lambda: now[0])
    old_kid = keys.signer().kid
    added = key_dir / "second.key.pem"
    added.write_bytes(_pem())
    published = {k["kid"] for k in keys.jwks()["keys"]}  # published at once ...
    assert len(published) == 2 and old_kid in published
    [new_kid] = published - {old_kid}
    assert keys.signer().kid == old_kid  # ... but signs only once every service has seen it
    now[0] = added.stat().st_mtime + NEW_KEY_DELAY_S - 1
    assert keys.signer().kid == old_kid
    now[0] = added.stat().st_mtime + NEW_KEY_DELAY_S
    assert keys.signer().kid == new_kid

    (key_dir / "broken.key.pem").write_bytes(b"not a key")
    assert {k["kid"] for k in keys.jwks()["keys"]} == published  # skipped while running
    with pytest.raises(ValueError, match="broken.key.pem"):
        TokenKeys.load_or_create(key_dir)  # refused at start


def test_the_first_key_signs_at_once(tmp_path):
    keys = TokenKeys.load_or_create(tmp_path / "token-signing")
    [jwk] = keys.jwks()["keys"]
    assert keys.signer().kid == jwk["kid"]


# Access tokens


def test_access_token_verifies_with_platform_verifier(env):
    s = env["sign_in"](amr=("otp", "totp", "mfa"))
    verifier = _platform_verifier(env)
    assert verifier.verify(s["access_token"]) == Principal(
        sub=s["identity_id"], kind="user", sid=s["session_id"], amr=["otp", "totp", "mfa"])
    [key] = env["client"].get("/.well-known/jwks.json").json()["keys"]
    assert jwt.get_unverified_header(s["access_token"]) == {"alg": "ES256", "typ": "at+jwt", "kid": key["kid"]}

    agent, owner, client_id = new_id("agt"), new_id("usr"), new_id("app")
    delegated = env["app"].state.issuer.access_token(sub=agent, kind="agent", sid=new_id("ses"),
                                                     scopes=("read", "write"), client_id=client_id, act=owner)
    principal = verifier.verify(delegated)
    assert (principal.sub, principal.kind, principal.client_id, principal.scopes, principal.act,
            principal.amr) == (agent, "agent", client_id, ["read", "write"], owner, [])

    for sid in (None, ""):  # a token without a session could never be revoked
        with pytest.raises(ValueError):
            env["app"].state.issuer.access_token(sub=s["identity_id"], kind="user", sid=sid)
    SessionRevocations(env["kv"]).revoke(s["session_id"])
    with pytest.raises(AalaiError) as refused:
        verifier.verify(s["access_token"])
    assert refused.value.code == "session_revoked"


def test_access_token_has_no_personal_claims(env):
    person = env["identity"].create_identity("user", {"type": "email", "value": "Priya.Sharma@Example.com"})
    s = env["sign_in"](person["id"], device_id=new_id("dev"))
    claims = jwt.decode(s["access_token"], options={"verify_signature": False})
    assert set(claims) == {"iss", "aud", "sub", "iat", "exp", "jti", "aalai_kind", "sid", "amr"}
    assert (claims["iss"], claims["aud"], claims["sub"], claims["aalai_kind"], claims["sid"], claims["amr"]) == \
        (env["settings"].auth_issuer, "aalai-platform", person["id"], "user", s["session_id"], ["otp"])
    assert claims["exp"] - claims["iat"] == 600
    payload = base64.urlsafe_b64decode(s["access_token"].split(".")[1] + "==").decode().lower()
    assert "priya" not in payload and "example.com" not in payload and "did:" not in payload

    everything = env["app"].state.issuer.access_token(
        sub=new_id("agt"), kind="agent", sid=new_id("ses"), scopes=("read",), client_id=new_id("app"),
        act=new_id("usr"), amr=("otp",))
    full = jwt.decode(everything, options={"verify_signature": False})
    assert set(full) == ACCESS_TOKEN_CLAIMS
    assert full["azp"] == full["client_id"] and full["act"] == {"sub": full["act"]["sub"]}


# Refresh-token rotation


def test_refresh_rotates_and_old_token_within_grace_is_409(env):
    s = env["sign_in"]()
    first = _refresh(env, s["refresh_token"])
    assert first.status_code == 200, first.text
    body = first.json()
    assert set(body) == {"access_token", "token_type", "expires_in", "session_id", "refresh_token"}
    assert (body["token_type"], body["expires_in"], body["session_id"]) == ("Bearer", 600, s["session_id"])
    assert body["refresh_token"] != s["refresh_token"]
    assert len(base64.urlsafe_b64decode(body["refresh_token"] + "=")) == 32
    assert first.headers["cache-control"] == "no-store" and "set-cookie" not in first.headers
    assert env["client"].get("/v1/auth/sessions", headers=_bearer(body["access_token"])).status_code == 200

    env["clock"].offset = 4  # a second tab, a moment later
    again = _refresh(env, s["refresh_token"])
    assert again.status_code == 409 and _code(again) == "refresh_token_already_rotated"
    assert "refresh_token" not in again.json() and "access_token" not in again.json()
    second = _refresh(env, body["refresh_token"])  # the session lives on
    assert second.status_code == 200, second.text
    assert _session(env, s["session_id"])["revoked_at"] is None

    chain = _rows(env, "select id, token_hash, parent_id, rotated_at from refresh_tokens"
                       " where session_id = :s order by created_at", s=s["session_id"])
    tokens = [s["refresh_token"], body["refresh_token"], second.json()["refresh_token"]]
    assert [r["token_hash"] for r in chain] == [_sha256(t) for t in tokens]  # only hashes are kept
    assert [r["parent_id"] for r in chain] == [None, chain[0]["id"], chain[1]["id"]]
    assert all(is_valid_id(r["id"], "rft") for r in chain)
    assert [r["rotated_at"] is not None for r in chain] == [True, True, False]
    stored = json.dumps([dict(r) for r in _rows(env, "select * from sessions")]
                        + [dict(r) for r in _rows(env, "select * from refresh_tokens")], default=str)
    assert not any(t in stored for t in tokens)

    for bad in ("nope", tokens[2] + "x", "x" * 1000):
        resp = _refresh(env, bad)
        assert resp.status_code == 401 and _code(resp) == "invalid_refresh_token"
    for nothing in (_refresh(env), _refresh(env, "")):  # no body, no cookie
        assert nothing.status_code == 401 and _code(nothing) == "invalid_refresh_token"


def test_refresh_token_expiry_and_client_binding(env):
    idle = env["sign_in"]()
    env["clock"].offset = 30 * DAY  # 30 days without a refresh
    resp = _refresh(env, idle["refresh_token"])
    assert resp.status_code == 401 and _code(resp) == "invalid_refresh_token"

    env["clock"].offset = 0
    s = env["sign_in"]()
    started = _session(env, s["session_id"])
    assert started["expires_at"] - started["created_at"] == timedelta(days=90)
    token = s["refresh_token"]
    for day in (29, 58, 87):  # refreshed within every 30 days, a session still ends at 90
        env["clock"].offset = day * DAY
        resp = _refresh(env, token)
        assert resp.status_code == 200, resp.text
        token = resp.json()["refresh_token"]
    [latest] = _rows(env, "select expires_at from refresh_tokens where token_hash = :h", h=_sha256(token))
    assert latest["expires_at"] == started["expires_at"]  # not 87 + 30 days
    env["clock"].offset = 90 * DAY
    assert _code(_refresh(env, token)) == "invalid_refresh_token"

    env["clock"].offset = 0
    client_id = new_id("app")
    app_session = env["sign_in"](client_id=client_id)
    resp = _refresh(env, app_session["refresh_token"])  # issued to an application, not to this endpoint
    assert resp.status_code == 401 and _code(resp) == "invalid_refresh_token"
    with unit_of_work(env["db"], RequestContext.system("authentication")) as uow:
        rotation = rotate(uow, app_session["refresh_token"], client_id=client_id, now=env["now"](),
                          settings=env["settings"])
    assert (rotation.session_id, rotation.identity_id, rotation.kind, rotation.client_id, rotation.amr,
            rotation.device_id) == (app_session["session_id"], app_session["identity_id"], "user", client_id,
                                    ["otp"], None)


def test_refresh_reuse_after_grace_revokes_session_and_raises_security_event(env):
    s = env["sign_in"]()
    newer = _refresh(env, s["refresh_token"]).json()
    env["clock"].offset = 6  # past the 5 s grace: the old token was copied
    reused = _refresh(env, s["refresh_token"])
    assert reused.status_code == 401 and _code(reused) == "refresh_token_reused"

    row = _session(env, s["session_id"])
    assert row["revoked_at"] is not None and row["revoke_reason"] == "refresh_token_reuse"
    assert _revoked(env, s["session_id"])
    assert all(r["revoked_at"] is not None for r in
               _rows(env, "select revoked_at from refresh_tokens where session_id = :s", s=s["session_id"]))
    assert _events(env, "security.detected") == [
        {"kind": "refresh_token_reuse", "severity": "high", "session_id": s["session_id"]}]
    assert _events(env, "session.revoked") == [
        {"session_id": s["session_id"], "identity_id": s["identity_id"], "reason": "refresh_token_reuse"}]

    env["clock"].offset = 0
    resp = _refresh(env, newer["refresh_token"])  # the thief's or the person's newer token: both dead
    assert resp.status_code == 401 and _code(resp) == "invalid_refresh_token"
    for token in (s["access_token"], newer["access_token"]):
        resp = env["client"].get("/v1/auth/sessions", headers=_bearer(token))
        assert resp.status_code == 401 and _code(resp) == "session_revoked"
    env["clock"].offset = 60
    assert _code(_refresh(env, s["refresh_token"])) == "invalid_refresh_token"
    assert len(_events(env, "security.detected")) == 1


def _waiting_on_locks(env) -> int:
    [row] = _rows(env, "select count(*) as n from pg_stat_activity"
                       " where datname = current_database() and wait_event_type = 'Lock'")
    return row["n"]


def test_concurrent_refresh_exactly_one_succeeds(env):
    s = env["sign_in"]()
    racers, results, lock = 10, [], threading.Lock()

    def refresh():
        resp = _refresh(env, s["refresh_token"], client=TestClient(env["app"], raise_server_exceptions=False))
        with lock:
            results.append(resp)

    threads = [threading.Thread(target=refresh) for _ in range(racers)]
    # Hold the token's row lock until every request is queued behind it, so all ten really race.
    with env["db"].engine.connect() as holder:
        held = holder.begin()
        holder.execute(text("select 1 from refresh_tokens where token_hash = :h for update"),
                       {"h": _sha256(s["refresh_token"])})
        for t in threads:
            t.start()
        deadline = time.monotonic() + 20
        while _waiting_on_locks(env) < racers:
            assert time.monotonic() < deadline, "the refreshes never queued on the row lock"
            time.sleep(0.02)
        held.rollback()
    for t in threads:
        t.join(20)

    assert sorted(r.status_code for r in results) == [200] + [409] * (racers - 1)
    assert {_code(r) for r in results if r.status_code == 409} == {"refresh_token_already_rotated"}
    assert len(_rows(env, "select 1 from refresh_tokens where session_id = :s", s=s["session_id"])) == 2


def test_cookie_delivery_sets_httponly_strict_cookie_and_refreshes_from_it(env):
    s = env["sign_in"]()
    c = env["client"]
    first = c.post("/v1/auth/token", headers={"Cookie": f"aalai_rt={s['refresh_token']}"})
    assert first.status_code == 200, first.text
    assert set(first.json()) == {"access_token", "token_type", "expires_in", "session_id"}  # no token in the body
    cookie = _cookie(first)
    assert cookie == {"value": cookie["value"], "httponly": True, "samesite": "Strict",
                      "path": "/v1/auth/token", "max-age": "2592000"}  # no Secure in test, no Domain
    assert cookie["value"] not in ("", s["refresh_token"])
    assert first.headers["cache-control"] == "no-store"

    second = c.post("/v1/auth/token")  # the browser sends the cookie it was given
    assert second.status_code == 200, second.text
    assert _cookie(second)["value"] not in (cookie["value"], s["refresh_token"])
    assert c.post("/v1/auth/token", headers={"Cookie": f"aalai_rt={cookie['value']}"}).status_code == 409

    for env_name, flag, secure in (("prod", None, True), ("dev", None, False), ("test", None, False),
                                   ("test", True, True), ("prod", False, False)):
        settings = env["settings"].model_copy(update={"env": env_name, "cookie_secure": flag})
        resp = token_response(access_token="at", refresh_token="rt", session_id="ses_x", expires_in=600,
                              delivery="cookie", settings=settings)
        assert ("secure" in _cookie(resp)) is secure, (env_name, flag)
        body = token_response(access_token="at", refresh_token="rt", session_id="ses_x", expires_in=600,
                              delivery="body", settings=settings)
        assert json.loads(body.body)["refresh_token"] == "rt" and "set-cookie" not in body.headers


# Signing out and managing sessions


def test_logout_revokes_and_next_request_401(env):
    s = env["sign_in"]()
    other = env["sign_in"](s["identity_id"])
    c = env["client"]
    resp = c.post("/v1/auth/logout", headers=s["auth"])
    assert resp.status_code == 204, resp.text
    cleared = _cookie(resp)
    assert cleared["value"] in ("", '""') and cleared["max-age"] == "0"
    assert (cleared["path"], cleared["httponly"], cleared["samesite"], "secure" in cleared) == \
        ("/v1/auth/token", True, "Strict", False)

    assert _revoked(env, s["session_id"])
    row = _session(env, s["session_id"])
    assert row["revoked_at"] is not None and row["revoke_reason"] == "logout"
    assert _events(env, "session.revoked") == [
        {"session_id": s["session_id"], "identity_id": s["identity_id"], "reason": "logout"}]

    after = c.get("/v1/auth/sessions", headers=s["auth"])
    assert after.status_code == 401 and _code(after) == "session_revoked"
    assert c.post("/v1/auth/logout", headers=s["auth"]).status_code == 401
    assert _code(_refresh(env, s["refresh_token"])) == "invalid_refresh_token"
    assert [x["id"] for x in c.get("/v1/auth/sessions", headers=other["auth"]).json()] == [other["session_id"]]
    assert c.post("/v1/auth/logout").status_code == 401


def test_list_and_revoke_own_sessions_only(env):
    alice, bob = env["identity"].create_identity("user")["id"], env["identity"].create_identity("user")["id"]
    phone = new_id("dev")
    a1, a2, a3 = env["sign_in"](alice, device_id=phone), env["sign_in"](alice), env["sign_in"](alice)
    b1 = env["sign_in"](bob)
    c, auth = env["client"], a1["auth"]

    def listed(headers=auth):
        resp = c.get("/v1/auth/sessions", headers=headers)
        assert resp.status_code == 200, resp.text
        return resp.json()

    sessions = listed()
    assert [x["id"] for x in sessions] == [a1["session_id"], a2["session_id"], a3["session_id"]]
    assert [x["current"] for x in sessions] == [True, False, False]
    assert all(set(x) == SESSION_FIELDS for x in sessions)
    assert (sessions[0]["device_id"], sessions[0]["amr"], sessions[0]["ip"], sessions[0]["user_agent"]) == \
        (phone, ["otp"], "203.0.113.7", "TestPhone/1.0")

    for someone_elses in (b1["session_id"], new_id("ses"), "not-an-id"):
        assert c.delete(f"/v1/auth/sessions/{someone_elses}", headers=auth).status_code == 404
    assert not _revoked(env, b1["session_id"]) and _session(env, b1["session_id"])["revoked_at"] is None

    other = c.delete(f"/v1/auth/sessions/{a2['session_id']}", headers=auth)
    assert other.status_code == 204 and "set-cookie" not in other.headers
    assert c.delete(f"/v1/auth/sessions/{a2['session_id']}", headers=auth).status_code == 404
    assert _session(env, a2["session_id"])["revoke_reason"] == "user_revoked"
    assert _code(c.get("/v1/auth/sessions", headers=a2["auth"])) == "session_revoked"
    assert [x["id"] for x in listed()] == [a1["session_id"], a3["session_id"]]

    kept = c.post("/v1/auth/sessions:revoke-all", json={"except_current": True}, headers=auth)
    assert kept.status_code == 200 and kept.json() == {"revoked": 1}
    assert "set-cookie" not in kept.headers
    assert [x["id"] for x in listed()] == [a1["session_id"]]
    assert _revoked(env, a3["session_id"])

    everything = c.post("/v1/auth/sessions:revoke-all", json={"except_current": False}, headers=auth)
    assert everything.status_code == 200 and everything.json() == {"revoked": 1}
    assert _cookie(everything)["max-age"] == "0"  # this browser's refresh cookie is dead too
    assert _code(c.get("/v1/auth/sessions", headers=auth)) == "session_revoked"
    assert [x["id"] for x in listed(b1["auth"])] == [b1["session_id"]]  # Bob is untouched

    a4 = env["sign_in"](alice)
    own = c.delete(f"/v1/auth/sessions/{a4['session_id']}", headers=a4["auth"])  # this very session
    assert own.status_code == 204 and _cookie(own)["max-age"] == "0"
    assert _code(c.get("/v1/auth/sessions", headers=a4["auth"])) == "session_revoked"


def test_device_revoked_event_revokes_that_devices_sessions(env):
    alice, bob = env["identity"].create_identity("user")["id"], env["identity"].create_identity("user")["id"]
    phone, laptop = new_id("dev"), new_id("dev")
    p1, p2 = env["sign_in"](alice, device_id=phone), env["sign_in"](alice, device_id=phone)
    on_laptop, bobs = env["sign_in"](alice, device_id=laptop), env["sign_in"](bob, device_id=phone)
    assert env["app"].state.subscriptions == ["device.revoked"]

    event = make_event("identity", "device.revoked", {"identity_id": alice, "device_id": phone})
    resp = _deliver(env, event)
    assert resp.status_code == 200 and resp.json()["handled"], resp.text
    for s in (p1, p2):
        assert _revoked(env, s["session_id"])
        assert _session(env, s["session_id"])["revoke_reason"] == "device_revoked"
    for s in (on_laptop, bobs):
        assert not _revoked(env, s["session_id"]) and _session(env, s["session_id"])["revoked_at"] is None
    assert sorted(e["session_id"] for e in _events(env, "session.revoked")) == \
        sorted([p1["session_id"], p2["session_id"]])
    assert _deliver(env, event).json() == {"handled": []}  # a redelivery is handled once

    forged = make_event("probe", "device.revoked", {"identity_id": alice, "device_id": laptop})
    resp = _deliver(env, forged)
    assert resp.status_code == 422 and _code(resp) == "source_mismatch"
    resp = _deliver(env, make_event("identity", "device.revoked", {"identity_id": alice}))
    assert resp.status_code == 422 and _code(resp) == "invalid_device_event"
    assert _deliver(env, make_event("identity", "device.revoked", {}), caller="identity").status_code == 403
    assert _session(env, on_laptop["session_id"])["revoked_at"] is None


def test_sweeper_expires_idle_and_old_sessions_and_emits_session_expired(env):
    clock, sweeper, start = env["clock"], env["app"].state.sweeper, env["now"]()

    def at(days):
        """A minute past ``days`` after the test began, for the app and as the sweeper's time."""
        clock.offset = days * DAY + 60
        return start + timedelta(days=days, minutes=1)

    def refresh(token):
        resp = _refresh(env, token)
        assert resp.status_code == 200, resp.text
        return resp.json()["refresh_token"]

    idle, old = env["sign_in"](), env["sign_in"]()
    old_token = refresh(old["refresh_token"])
    assert sweeper.run_once(at(29)) == 0
    old_token = refresh(old_token)
    now = at(30)
    assert _code(_refresh(env, idle["refresh_token"])) == "invalid_refresh_token"  # before it is swept too
    assert sweeper.run_once(now) == 1  # 30 days without a refresh
    at(58)
    old_token = refresh(old_token)
    at(60)
    fresh = env["sign_in"]()
    at(87)
    old_token, fresh_token = refresh(old_token), refresh(fresh["refresh_token"])
    assert sweeper.run_once(at(90)) == 1  # 90 days old, however recently refreshed
    assert sweeper.run_once(at(90)) == 0

    expired = [idle, old]
    assert _events(env, "session.expired") == [
        {"session_id": s["session_id"], "identity_id": s["identity_id"]} for s in expired]
    assert [(e["session_id"], e["reason"]) for e in _events(env, "session.revoked")] == \
        [(s["session_id"], "expired") for s in expired]
    for s in expired:
        assert _revoked(env, s["session_id"]) and _session(env, s["session_id"])["revoke_reason"] == "expired"
    assert _session(env, fresh["session_id"])["revoked_at"] is None
    assert refresh(fresh_token)
    assert [a["details"] for a in _audits(env, "auth.session.revoked")] == [{"reason": "expired"}] * 2

    loop = sweeper_loop(env["app"])  # how the service runs it: every 60 s, at the app's clock
    assert (loop.name, loop.interval_s) == ("session-sweeper", 60)
    at(121)
    loop.fn()
    assert _session(env, fresh["session_id"])["revoke_reason"] == "expired"


def test_session_revocation_when_kv_down_is_503_and_db_untouched(env):
    kv, c = env["kv"], env["client"]
    phone = new_id("dev")
    s = env["sign_in"]()
    on_phone = env["sign_in"](s["identity_id"], device_id=phone)
    copied = env["sign_in"]()
    _refresh(env, copied["refresh_token"])

    def untouched():
        assert _rows(env, "select 1 from sessions where revoked_at is not null") == []
        assert _rows(env, "select 1 from refresh_tokens where revoked_at is not null") == []
        assert _events(env, "session.revoked") == [] and _events(env, "security.detected") == []

    def unavailable(resp):
        assert resp.status_code == 503, resp.text
        assert _code(resp) == "session_store_unavailable"

    kv.writes_down = True  # the revocation cannot be written: nothing else may change
    unavailable(c.post("/v1/auth/logout", headers=s["auth"]))
    unavailable(c.delete(f"/v1/auth/sessions/{on_phone['session_id']}", headers=s["auth"]))
    unavailable(c.post("/v1/auth/sessions:revoke-all", json={"except_current": False}, headers=s["auth"]))
    env["clock"].offset = 6
    unavailable(_refresh(env, copied["refresh_token"]))  # a reuse that cannot be acted on issues nothing
    env["clock"].offset = 0
    device_event = make_event("identity", "device.revoked", {"identity_id": s["identity_id"], "device_id": phone})
    unavailable(_deliver(env, device_event))  # the broker redelivers it later
    with pytest.raises(ServiceUnavailable):
        env["app"].state.sweeper.run_once(env["now"]() + timedelta(days=91))
    untouched()

    kv.reads_down = True  # nor can a revocation be checked: no request gets through
    unavailable(c.post("/v1/auth/logout", headers=s["auth"]))
    untouched()

    kv.reads_down = kv.writes_down = False
    assert _deliver(env, device_event).json()["handled"]
    assert _session(env, on_phone["session_id"])["revoke_reason"] == "device_revoked"
    assert c.post("/v1/auth/logout", headers=s["auth"]).status_code == 204
    env["clock"].offset = 6
    assert _code(_refresh(env, copied["refresh_token"])) == "refresh_token_reused"


def test_session_actions_are_audited(env, caplog):
    caplog.set_level(logging.DEBUG)
    c = env["client"]
    s = env["sign_in"]()
    person = s["identity_id"]
    newer = _refresh(env, s["refresh_token"]).json()
    env["clock"].offset = 6
    assert _code(_refresh(env, s["refresh_token"])) == "refresh_token_reused"
    env["clock"].offset = 0
    phone = new_id("dev")
    t, u, on_phone = env["sign_in"](person), env["sign_in"](person), env["sign_in"](person, device_id=phone)
    assert c.delete(f"/v1/auth/sessions/{u['session_id']}", headers=t["auth"]).status_code == 204
    assert c.post("/v1/auth/logout", headers=t["auth"]).status_code == 204
    assert _deliver(env, make_event("identity", "device.revoked",
                                    {"identity_id": person, "device_id": phone})).status_code == 200

    def summary(action):
        return [(a["actor_id"], a["actor_type"], a["resource_type"], a["resource_id"], a["result"], a["reason"],
                 a["details"], a["subject_pseudonym"]) for a in _audits(env, action)]

    assert summary("auth.token.refreshed") == [
        (person, "user", "session", s["session_id"], "success", None, {}, None)]
    assert summary("auth.refresh_token.reused") == [
        (None, "anonymous", "session", s["session_id"], "denied", "refresh_token_reused", {}, None)]
    assert summary("auth.logout") == [(person, "user", "session", t["session_id"], "success", None, {}, None)]
    assert summary("auth.session.revoked") == [
        (person, "user", "session", u["session_id"], "success", None, {"reason": "user_revoked"}, None),
        ("authentication", "service", "session", on_phone["session_id"], "success", None,
         {"reason": "device_revoked"}, None)]

    records = _events(env, "audit.recorded")
    assert all(a["resource_id"] is None or a["resource_id"].startswith("ses_") for a in records)
    assert all(person not in json.dumps(a["details"]) for a in records)  # an AALAI ID only as the actor
    secrets = [s["refresh_token"], s["access_token"], newer["refresh_token"], newer["access_token"],
               t["refresh_token"], t["access_token"], _sha256(s["refresh_token"]), _sha256(newer["refresh_token"])]
    outbox = json.dumps([dict(r) for r in _rows(env, "select type, subject, data from event_outbox")], default=str)
    for secret in secrets:
        assert secret not in outbox and secret not in caplog.text


def test_all_routes_classified(env):
    assert unclassified_routes(env["app"]) == []


# The identity service, and the settings


def _shape(value):
    """Keys and value types, so two answers compare without their ids."""
    if isinstance(value, dict):
        return {k: _shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(v) for v in value]
    return type(value).__name__


def _outcome(call):
    try:
        return "ok", _shape(call())
    except AalaiError as e:
        return "error", e.status, e.code


def _identity_script(identity) -> list:
    """The same calls against identity or its fake; the answers' shapes and statuses."""
    person = identity.create_identity("user", {"type": "mobile", "value": "+91 98765 43210"})
    other = identity.create_identity("user")
    found = identity.lookup("mobile", "0091-98765-43210")
    added = identity.add_identifier(person["id"], "email", "User@Example.COM ")
    new_device = identity.touch_device(person["id"], DeviceInfo(name="Phone", user_agent="TestPhone/1.0"))
    known = identity.touch_device(person["id"], DeviceInfo(device_token=new_device["device_token"]))
    return [
        _shape(person), _shape(other), _shape(found), found["identity_id"] == person["id"],
        _shape(added), identity.add_identifier(person["id"], "email", "user@example.com") == added,
        _outcome(lambda: identity.add_identifier(other["id"], "email", "user@example.com")),
        _outcome(lambda: identity.add_identifier(new_id("usr"), "email", "new@example.com")),
        _outcome(lambda: identity.lookup("email", "nobody@example.com")),
        _outcome(lambda: identity.lookup("email", "not an email")),
        _outcome(lambda: identity.create_identity("user", {"type": "mobile", "value": "9876543210"})),
        _outcome(lambda: identity.create_identity("agent")),
        _shape(new_device), _shape(known), known["device_id"] == new_device["device_id"],
        _outcome(lambda: identity.touch_device(new_id("usr"), DeviceInfo())),
        _shape(identity.get_identity(person["id"])), identity.get_identity(person["id"])["did"] == person["did"],
        _outcome(lambda: identity.get_identity(new_id("usr"))),
        _outcome(lambda: identity.get_identity("../internal/v1/clients/x")),
        _outcome(lambda: identity.get_client(new_id("app"))),
        _outcome(lambda: identity.get_client("../identities/x")),
        # Removing: another identity's, one unknown, a bad id, then one of theirs, and never the last.
        _outcome(lambda: identity.remove_identifier(other["id"], added["credential_id"])),
        _outcome(lambda: identity.remove_identifier(new_id("usr"), added["credential_id"])),
        _outcome(lambda: identity.remove_identifier(person["id"], new_id("idc"))),
        _outcome(lambda: identity.remove_identifier(person["id"], "../../clients/x")),
        _outcome(lambda: identity.remove_identifier("../x", added["credential_id"])),
        identity.remove_identifier(person["id"], added["credential_id"]),
        identity.lookup("email", "user@example.com"),
        _outcome(lambda: identity.remove_identifier(person["id"], added["credential_id"])),
        _outcome(lambda: identity.remove_identifier(
            person["id"], identity.add_identifier(person["id"], "mobile", "9876543210")["credential_id"])),
    ]


@pytest.fixture
def real_identity(pg, env):
    """The identity service in process, reached by HttpIdentityClient as authentication reaches it."""
    from aalai_identity import MIGRATIONS_DIR as IDENTITY_MIGRATIONS
    from aalai_identity.main import build_app as build_identity
    from aalai_identity.settings import IdentitySettings

    url = pg.create_database()
    apply_migrations(url, [IDENTITY_MIGRATIONS])
    settings = IdentitySettings(service_name="identity", port=0, env="test", database_url=url,
                                keys_dir=env["keys"], services_file=env["settings"].services_file,
                                id_domain="id.aalai.test", public_base_url="https://id.aalai.test")
    users, kv = TestIssuer(), MemoryKV()
    app = TestClient(build_identity(settings, kv=kv, verifier=users.verifier(kv)), raise_server_exceptions=False)
    sent = []

    def forward(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        r = app.request(request.method, request.url.raw_path.decode(), content=request.content,
                        headers=request.headers)
        return httpx.Response(r.status_code, content=r.content, headers=r.headers)

    client = HttpIdentityClient(ServiceSigner("authentication", env["keys"]),
                                ServiceDirectory.load(env["settings"].services_file),
                                transport=httpx.MockTransport(forward))
    return {"client": client, "app": app, "users": users, "sent": sent}


def test_fake_identity_mirrors_identity_internal_api(env, real_identity):
    real, fake = real_identity["client"], env["identity"]
    assert _identity_script(real) == _identity_script(fake)
    assert not any(".." in path for path in real_identity["sent"])  # bad ids never reach a path

    owner = real.create_identity("user")["id"]
    registered = real_identity["app"].post(
        "/v1/applications", headers=_bearer(real_identity["users"].token(owner)),
        json={"name": "Demo", "client_type": "public", "redirect_uris": ["https://app.example/callback"]})
    assert registered.status_code == 201, registered.text
    assert _shape(real.get_client(registered.json()["client_id"])) == \
        _shape(fake.get_client(fake.add_client()["client_id"]))

    signing = ec.generate_private_key(ec.SECP256R1())
    jwk = {k: v for k, v in json.loads(ECAlgorithm.to_jwk(signing.public_key())).items()
           if k in ("kty", "crv", "x", "y")}
    proof = jwt.encode({"aud": "did:web:id.aalai.test", "sub": owner, "purpose": "agent", "iat": int(time.time())},
                       signing, algorithm="ES256", headers={"typ": "aalai-key-proof+jwt"})
    encryption = json.loads(ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP256R1()).public_key()))
    agent = real_identity["app"].post(
        "/v1/agents", headers=_bearer(real_identity["users"].token(owner)),
        json={"name": "Helper", "description": "Files the books", "signing_jwk": jwk, "encryption_jwk": encryption,
              "key_proof": proof})
    assert agent.status_code == 201, agent.text
    real_agent = real.get_client(agent.json()["agent_id"])
    fake_agent = fake.get_client(fake.add_agent(jwk=jwk)["client_id"])
    assert _shape(real_agent) == _shape(fake_agent)
    assert {k: real_agent[k] for k in ("kind", "client_type", "redirect_uris", "jwks", "status")} == \
        {k: fake_agent[k] for k in ("kind", "client_type", "redirect_uris", "jwks", "status")}


@pytest.mark.parametrize("failure", [
    lambda request: httpx.Response(500, json={"error": {"code": "internal_error", "message": "x"}}),
    lambda request: httpx.Response(503, text="down"),
    lambda request: (_ for _ in ()).throw(httpx.ConnectError("refused", request=request)),
])
def test_identity_outage_is_503_identity_unavailable(env, failure):
    client = HttpIdentityClient(ServiceSigner("authentication", env["keys"]),
                                ServiceDirectory.load(env["settings"].services_file),
                                transport=httpx.MockTransport(failure), retries=0)
    for call in (lambda: client.lookup("email", "a@example.com"), lambda: client.create_identity("user"),
                 lambda: client.get_identity(new_id("usr")), lambda: client.get_client(new_id("app"))):
        with pytest.raises(ServiceUnavailable) as e:
            call()
        assert (e.value.status, e.value.code) == (503, "identity_unavailable")
    env["identity"].down = True
    with pytest.raises(ServiceUnavailable) as e:
        env["identity"].lookup("email", "a@example.com")
    assert e.value.code == "identity_unavailable"


def test_device_info_takes_the_request_user_agent_unless_given():
    assert DeviceInfo().with_user_agent("Browser/2").user_agent == "Browser/2"
    assert DeviceInfo(user_agent="App/1").with_user_agent("Browser/2").user_agent == "App/1"
    for field, limit in (("name", 100), ("platform", 50), ("user_agent", 512)):
        with pytest.raises(ValueError):
            DeviceInfo(**{field: "x" * (limit + 1)})
    with pytest.raises(ValueError):
        DeviceInfo(name="\ud800")  # cannot be sent on


def test_settings_defaults():
    s = AuthSettings(service_name="authentication", port=0)
    assert (s.access_token_ttl_s, s.refresh_idle_ttl_s, s.session_max_age_s, s.refresh_reuse_grace_s,
            s.otp_ttl_s, s.otp_max_attempts, s.qr_ttl_s) == (600, 2592000, 7776000, 5, 300, 5, 120)
    assert (s.webauthn_rp_id, s.webauthn_rp_name, s.access_app_url) == \
        ("localhost", "AALAI", "http://localhost:3100")
    assert s.webauthn_origins == PORTAL_ORIGINS
    assert (s.secure_cookies, s.dev_inbox_enabled) == (False, True)
    prod = s.model_copy(update={"env": "prod"})
    assert (prod.secure_cookies, prod.dev_inbox_enabled) == (True, False)
    assert s.model_copy(update={"cookie_secure": True, "dev_inbox": False}).secure_cookies is True
    assert s.model_copy(update={"dev_inbox": False}).dev_inbox_enabled is False
