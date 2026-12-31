"""OpenID Connect for applications: the authorization code flow with PKCE, single use of the code, the
id_token, userinfo, discovery, and the RFC 6749 error shape."""
import json
import logging
import threading
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm

from aalai_common.errors import Unauthorized
from aalai_common.ids import new_id

from oauth_helpers import (CODE_RESPONSE, ID_TOKEN_CLAIMS, REDIRECT, assertion, audits, authorize, bearer, claims,
                           client_auth, events, exchange, issued_code, keypair, oauth_error, pkce, platform_error,
                           revoked, rows, session, sha256_hex, signed_in_to, token)

FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def _person(env, **sign_in):
    """A person with an email address, signed in to AALAI on a device of theirs."""
    person = env["identity"].create_identity("user", {"type": "email", "value": "Priya.Sharma@Example.com"})
    return env["sign_in"](person["id"], device_id=new_id("dev"), **sign_in)


def _app_sessions(env, app) -> list[dict]:
    return rows(env, "select * from sessions where client_id = :c order by created_at, id", c=app["client_id"])


def _verified_id_token(env, id_token: str, audience: str) -> dict:
    [key] = env["client"].get("/.well-known/jwks.json").json()["keys"]
    return jwt.decode(id_token, ECAlgorithm.from_jwk(json.dumps(key)), algorithms=["ES256"], audience=audience,
                      issuer=env["settings"].auth_issuer)


# The authorization code flow


def test_auth_code_pkce_flow_and_id_token_claims(env):
    c = env["client"]
    person = _person(env, amr=("otp", "totp", "mfa"))
    sub, did = person["identity_id"], env["identity"].get_identity(person["identity_id"])["did"]
    shop = env["identity"].add_client(name="Asha's Bakery")
    verifier, challenge = pkce()
    resp = authorize(env, person, shop, challenge=challenge, state="st-42", nonce="n-42")
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store" and set(resp.json()) == {"redirect_to"}
    sent_back = urlsplit(resp.json()["redirect_to"])
    assert f"{sent_back.scheme}://{sent_back.netloc}{sent_back.path}" == REDIRECT
    query = parse_qs(sent_back.query)
    assert set(query) == {"code", "state"} and query["state"] == ["st-42"]
    code = query["code"][0]
    assert len(code) == 43  # 32 random bytes, base64url
    kept = env["kv"].get("oauth:code:" + sha256_hex(code))  # under its SHA-256 only
    assert kept is not None and code not in kept

    resp = exchange(env, shop, code, verifier)
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    body = resp.json()
    assert set(body) == CODE_RESPONSE and (body["token_type"], body["expires_in"]) == ("Bearer", 600)

    [key] = c.get("/.well-known/jwks.json").json()["keys"]
    assert jwt.get_unverified_header(body["id_token"]) == {"alg": "ES256", "typ": "JWT", "kid": key["kid"]}
    id_claims = _verified_id_token(env, body["id_token"], shop["client_id"])
    assert set(id_claims) == ID_TOKEN_CLAIMS
    [row] = _app_sessions(env, shop)
    signed_in_at = session(env, person["session_id"])["created_at"]
    assert (id_claims["sub"], id_claims["aud"], id_claims["azp"], id_claims["nonce"], id_claims["amr"],
            id_claims["sid"], id_claims["aalai_did"]) == \
        (sub, shop["client_id"], shop["client_id"], "n-42", ["otp", "totp", "mfa"], row["id"], did)
    assert id_claims["exp"] - id_claims["iat"] == 600
    assert id_claims["auth_time"] == int(signed_in_at.timestamp())  # when the person signed in, not now
    payload = json.dumps(id_claims).lower()
    assert "priya" not in payload and "example.com" not in payload  # no personal claims

    access = claims(body["access_token"])
    assert (access["sub"], access["aalai_kind"], access["client_id"], access["azp"], access["scope"],
            access["sid"], access["amr"]) == (sub, "user", shop["client_id"], shop["client_id"], "openid",
                                              row["id"], ["otp", "totp", "mfa"])
    assert "act" not in access
    # A session of its own for the application, from the device the person allowed it on.
    assert (row["identity_id"], row["device_id"], row["scope"], row["amr"]) == \
        (sub, session(env, person["session_id"])["device_id"], "openid", ["otp", "totp", "mfa"])
    assert c.get("/v1/oauth/userinfo", headers=bearer(body["access_token"])).json() == {"sub": sub,
                                                                                        "aalai_did": did}

    [issued] = audits(env, "auth.oauth.code_issued")
    assert (issued["actor_id"], issued["resource_type"], issued["resource_id"], issued["details"]) == \
        (sub, "oauth_client", shop["client_id"], {})
    [tokens] = audits(env, "auth.oauth.token_issued")
    assert (tokens["actor_id"], tokens["resource_type"], tokens["resource_id"], tokens["details"]) == \
        (sub, "session", row["id"], {"client_id": shop["client_id"], "grant_type": "authorization_code"})


def test_redirect_uri_must_match_exactly(env):
    person = env["sign_in"]()
    local = "http://localhost:8080/cb"
    shop = env["identity"].add_client(redirect_uris=[REDIRECT, local])
    verifier, challenge = pkce()
    for wrong in (REDIRECT + "/", REDIRECT + "?x=1", "https://APP.example/callback", REDIRECT + "#f",
                  "https://evil.example/callback", "http://app.example/callback", "", 42, None):
        resp = authorize(env, person, shop, challenge=challenge, redirect_uri=wrong)
        assert oauth_error(resp) == (400, "invalid_request"), wrong  # never redirected to
    assert audits(env, "auth.oauth.code_issued") == []

    # A code is bound to the registered URI it was asked for.
    code = issued_code(authorize(env, person, shop, challenge=challenge, redirect_uri=local))
    for other in (REDIRECT, local + "/", None):
        assert oauth_error(exchange(env, shop, code, verifier, redirect_uri=other)) == (400, "invalid_grant")
    assert exchange(env, shop, code, verifier, redirect_uri=local).status_code == 200  # not used up by those


def test_pkce_required_and_verifier_checked(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    verifier, challenge = pkce()
    for over in ({"code_challenge_method": "plain"}, {"code_challenge_method": None}, {"code_challenge": None},
                 {"code_challenge": challenge[:-1]}, {"code_challenge": challenge + "A"},
                 {"code_challenge": challenge[:-1] + "="}):
        resp = authorize(env, person, shop, challenge=challenge, **over)
        assert oauth_error(resp) == (400, "invalid_request"), over

    code = issued_code(authorize(env, person, shop, challenge=challenge))
    other_verifier, _ = pkce()
    for wrong in (other_verifier, challenge, verifier[:-1], verifier + "x", "x" * 129, None):  # challenge: "plain"
        assert oauth_error(exchange(env, shop, code, verifier, code_verifier=wrong)) == (400, "invalid_grant")
    assert _app_sessions(env, shop) == []
    assert exchange(env, shop, code, verifier).status_code == 200


def test_code_second_redemption_revokes_first_session(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    first = signed_in_to(env, person, shop)
    [row] = _app_sessions(env, shop)
    assert row["revoked_at"] is None

    again = exchange(env, shop, first["code"], first["verifier"])
    assert oauth_error(again) == (400, "invalid_grant")
    assert "access_token" not in again.text and "id_token" not in again.text
    row = session(env, row["id"])
    assert row["revoked_at"] is not None and row["revoke_reason"] == "code_replayed" and revoked(env, row["id"])
    used = env["client"].get("/v1/oauth/userinfo", headers=bearer(first["access_token"]))
    assert platform_error(used) == (401, "session_revoked")
    refreshed = token(env, grant_type="refresh_token", refresh_token=first["refresh_token"],
                      client_id=shop["client_id"])
    assert oauth_error(refreshed) == (400, "invalid_grant")

    [replayed] = audits(env, "auth.oauth.code_replayed")
    assert (replayed["result"], replayed["reason"], replayed["resource_type"], replayed["resource_id"]) == \
        ("denied", "code_replayed", "oauth_client", shop["client_id"])
    [ended] = [a for a in audits(env, "auth.session.revoked") if a["resource_id"] == row["id"]]
    assert ended["details"] == {"reason": "code_replayed"}
    assert {"kind": "authorization_code_replay", "severity": "high", "session_id": row["id"]} in \
        events(env, "security.detected")
    # Any later try is refused too, with nothing left to revoke; the person's own session lives on.
    assert oauth_error(exchange(env, shop, first["code"], first["verifier"])) == (400, "invalid_grant")
    assert session(env, person["session_id"])["revoked_at"] is None and len(_app_sessions(env, shop)) == 1


def test_code_redemption_race_issues_one_session(env, monkeypatch):
    app, person = env["app"], env["sign_in"]()
    codes = app.state.oauth_codes

    # The winner records its session only after a racing redemption has marked the code replayed and
    # found no session to revoke: the winner then ends its own session, and fails too.
    shop = env["identity"].add_client()
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, shop, challenge=challenge))
    started, carry_on, results = threading.Event(), threading.Event(), {}
    record = codes.record_session

    def held(*args):
        started.set()
        carry_on.wait(10)
        record(*args)

    monkeypatch.setattr(codes, "record_session", held)
    winner = threading.Thread(target=lambda: results.update(winner=exchange(
        env, shop, code, verifier, client=TestClient(app, raise_server_exceptions=False))))
    winner.start()
    assert started.wait(10)
    loser = exchange(env, shop, code, verifier)
    carry_on.set()
    winner.join(20)
    assert oauth_error(loser) == oauth_error(results["winner"]) == (400, "invalid_grant")
    [row] = _app_sessions(env, shop)
    assert (row["revoke_reason"], revoked(env, row["id"])) == ("code_replayed", True)
    monkeypatch.undo()

    # Many racers at once: one session is started, and it does not survive.
    racers, shop = 8, env["identity"].add_client()
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, shop, challenge=challenge))
    meeting, claim = threading.Barrier(racers), codes.claim

    def gated(*args):  # every racer has checked the code before any of them claims it
        meeting.wait(10)
        return claim(*args)

    monkeypatch.setattr(codes, "claim", gated)
    answers, lock = [], threading.Lock()

    def run():
        resp = exchange(env, shop, code, verifier, client=TestClient(app, raise_server_exceptions=False))
        with lock:
            answers.append(resp)

    threads = [threading.Thread(target=run) for _ in range(racers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    statuses = sorted(r.status_code for r in answers)
    assert len(answers) == racers and statuses.count(400) >= racers - 1 and set(statuses) <= {200, 400}, statuses
    assert {oauth_error(r)[1] for r in answers if r.status_code == 400} == {"invalid_grant"}
    [row] = _app_sessions(env, shop)
    assert session(env, row["id"])["revoke_reason"] == "code_replayed" and revoked(env, row["id"])
    for won in (r.json() for r in answers if r.status_code == 200):  # the one winner's tokens, if it got any
        assert platform_error(env["client"].get("/v1/oauth/userinfo", headers=bearer(won["access_token"]))) == \
            (401, "session_revoked")


def test_code_expires_after_60s(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    early, late = pkce(), pkce()
    early_code = issued_code(authorize(env, person, shop, challenge=early[1]))
    late_code = issued_code(authorize(env, person, shop, challenge=late[1]))
    env["clock"].offset = 59
    assert exchange(env, shop, early_code, early[0]).status_code == 200
    env["clock"].offset = 61
    assert oauth_error(exchange(env, shop, late_code, late[0])) == (400, "invalid_grant")
    assert len(_app_sessions(env, shop)) == 1


def test_code_dies_with_the_session_that_allowed_it(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, shop, challenge=challenge))
    assert env["client"].post("/v1/auth/logout", headers=person["auth"]).status_code == 204
    assert oauth_error(exchange(env, shop, code, verifier)) == (400, "invalid_grant")
    assert _app_sessions(env, shop) == []


def test_two_apps_get_same_sub_and_did(env):
    person = env["sign_in"]()
    did = env["identity"].get_identity(person["identity_id"])["did"]
    shop, bank = env["identity"].add_client(name="Shop"), env["identity"].add_client(name="Bank")
    at_shop, at_bank = signed_in_to(env, person, shop), signed_in_to(env, person, bank)
    shop_claims = _verified_id_token(env, at_shop["id_token"], shop["client_id"])
    bank_claims = _verified_id_token(env, at_bank["id_token"], bank["client_id"])
    assert (shop_claims["sub"], shop_claims["aalai_did"]) == (bank_claims["sub"], bank_claims["aalai_did"]) == \
        (person["identity_id"], did)  # subject type "public": one AALAI ID everywhere
    assert shop_claims["sid"] != bank_claims["sid"] and shop_claims["aud"] != bank_claims["aud"]
    for tokens in (at_shop, at_bank):
        assert env["client"].get("/v1/oauth/userinfo", headers=bearer(tokens["access_token"])).json() == \
            {"sub": person["identity_id"], "aalai_did": did}


def test_unknown_scope_rejected(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    _, challenge = pkce()
    for scope in ("openid profile", "profile", "openid email", "", None, "OPENID", ["openid"]):
        resp = authorize(env, person, shop, challenge=challenge, scope=scope)
        assert oauth_error(resp) == (400, "invalid_scope"), scope
    assert audits(env, "auth.oauth.code_issued") == []
    assert len(issued_code(authorize(env, person, shop, challenge=challenge, scope="openid openid"))) == 43


def test_userinfo_returns_only_sub_and_did(env):
    c, person = env["client"], env["sign_in"]()
    did = env["identity"].get_identity(person["identity_id"])["did"]
    tokens = signed_in_to(env, person, env["identity"].add_client())
    for auth in (bearer(tokens["access_token"]), person["auth"]):
        resp = c.get("/v1/oauth/userinfo", headers=auth)
        assert resp.status_code == 200 and resp.json() == {"sub": person["identity_id"], "aalai_did": did}
        assert resp.headers["cache-control"] == "no-store"
    assert platform_error(c.get("/v1/oauth/userinfo")) == (401, "unauthenticated")
    env["identity"].down = True
    assert platform_error(c.get("/v1/oauth/userinfo", headers=person["auth"])) == (503, "identity_unavailable")


def test_id_token_rejected_as_access_token(env):
    c, person = env["client"], env["sign_in"]()
    id_token = signed_in_to(env, person, env["identity"].add_client())["id_token"]
    for resp in (c.get("/v1/oauth/userinfo", headers=bearer(id_token)),
                 c.get("/v1/auth/sessions", headers=bearer(id_token)),
                 c.post("/v1/auth/logout", headers=bearer(id_token))):
        assert platform_error(resp) == (401, "invalid_token")
    # The worst case: a verifier that trusts the very key that signed it, as every service does.
    assert jwt.get_unverified_header(id_token)["kid"] == env["app"].state.token_keys.signer().kid
    with pytest.raises(Unauthorized) as refused:
        env["app"].state.verifier.verify(id_token)
    assert refused.value.code == "invalid_token"
    assert claims(id_token)["aud"] != "aalai-platform" and jwt.get_unverified_header(id_token)["typ"] == "JWT"


# GET /v1/oauth/authorize, discovery, errors


def test_get_authorize_redirects_to_access_app(env):
    c = env["client"]
    query = "client_id=app_1&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code&scope=openid&state=a~b"
    forged = {"Host": "evil.example", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http"}
    resp = c.get("/v1/oauth/authorize?" + query, headers=forged, follow_redirects=False)
    assert resp.status_code == 302 and resp.headers["cache-control"] == "no-store"
    assert resp.headers["location"] == env["settings"].access_app_url + "/authorize?" + query  # the query as sent
    bare = c.get("/v1/oauth/authorize", follow_redirects=False)
    assert bare.status_code == 302 and bare.headers["location"] == env["settings"].access_app_url + "/authorize"
    refused = c.get("/v1/oauth/authorize?state=" + "x" * 5000, follow_redirects=False)
    assert oauth_error(refused) == (400, "invalid_request")


def test_discovery_matches_implementation(env):
    c, issuer = env["client"], env["settings"].auth_issuer
    doc = c.get("/.well-known/openid-configuration").json()
    paths = c.get("/openapi.json").json()["paths"]
    for field, methods in (("authorization_endpoint", {"get", "post"}), ("token_endpoint", {"post"}),
                           ("userinfo_endpoint", {"get"}), ("jwks_uri", {"get"})):
        assert doc[field].startswith(issuer + "/"), field
        assert methods <= set(paths[doc[field][len(issuer):]]), field
    assert (doc["issuer"], doc["response_types_supported"], doc["response_modes_supported"],
            doc["subject_types_supported"], doc["scopes_supported"]) == (issuer, ["code"], ["query"], ["public"],
                                                                         ["openid"])
    assert doc["grant_types_supported"] == ["authorization_code", "refresh_token", "client_credentials"]
    for grant in doc["grant_types_supported"]:  # each is served (an unknown client is all that is wrong here)
        assert oauth_error(token(env, grant_type=grant, client_id=new_id("app"))) == (401, "invalid_client")
    assert oauth_error(token(env, grant_type="password", client_id=new_id("app"))) == (400,
                                                                                        "unsupported_grant_type")
    assert doc["code_challenge_methods_supported"] == ["S256"]
    assert doc["token_endpoint_auth_methods_supported"] == ["none", "private_key_jwt"]
    assert doc["token_endpoint_auth_signing_alg_values_supported"] == ["ES256"]
    assert doc["id_token_signing_alg_values_supported"] == ["ES256"]
    person = env["sign_in"]()
    tokens = signed_in_to(env, person, env["identity"].add_client())
    assert jwt.get_unverified_header(tokens["id_token"])["alg"] == "ES256"
    userinfo = c.get(doc["userinfo_endpoint"][len(issuer):], headers=bearer(tokens["access_token"])).json()
    assert set(doc["claims_supported"]) == ID_TOKEN_CLAIMS | set(userinfo)


def test_oauth_errors_use_rfc6749_shape(env):
    c, person, shop = env["client"], env["sign_in"](), env["identity"].add_client()
    verifier, challenge = pkce()
    refusals = [
        (c.post("/v1/oauth/token", json={"grant_type": "client_credentials"}), 400, "invalid_request"),
        (token(env), 400, "invalid_request"),  # no grant_type
        (token(env, grant_type="password"), 400, "unsupported_grant_type"),
        (c.post("/v1/oauth/token", content="grant_type=refresh_token&grant_type=x", headers=FORM), 400,
         "invalid_request"),
        (c.post("/v1/oauth/token", content=b"grant_type=%ff", headers=FORM), 400, "invalid_request"),
        (c.post("/v1/oauth/token", content="&".join(f"p{i}=v" for i in range(40)), headers=FORM), 400,
         "invalid_request"),
        (token(env, grant_type="authorization_code", client_id=new_id("app"), code="x"), 401, "invalid_client"),
        (token(env, grant_type="authorization_code", client_id="not-an-id", code="x"), 401, "invalid_client"),
        (exchange(env, shop, "no-such-code", verifier), 400, "invalid_grant"),
        (token(env, grant_type="authorization_code", client_id=shop["client_id"]), 400, "invalid_request"),
        (token(env, grant_type="refresh_token", client_id=shop["client_id"], refresh_token="nope"), 400,
         "invalid_grant"),
        (authorize(env, person, shop, challenge=challenge, client_id=new_id("app")), 400, "invalid_client"),
        (authorize(env, person, shop, challenge=challenge, response_type="token"), 400, "unsupported_response_type"),
        (authorize(env, person, shop, challenge=challenge, state=None), 400, "invalid_request"),
        (authorize(env, person, shop, challenge=challenge, state="a\nb"), 400, "invalid_request"),
        (authorize(env, person, shop, challenge=challenge, nonce="n" * 600), 400, "invalid_request"),
    ]
    for resp, status, error in refusals:
        assert oauth_error(resp) == (status, error), resp.text
        body = resp.json()
        assert body["error_description"] and body["request_id"] == resp.headers["x-request-id"]
        assert resp.headers["cache-control"] == "no-store"
        for echoed in ("no-such-code", "nope", "not-an-id", "nnnnnnnn"):  # nothing a client sent is quoted
            assert echoed not in body["error_description"]
    reasons = {a["reason"] for a in audits(env, "http.POST /v1/oauth/token")}
    assert {"invalid_request", "unsupported_grant_type", "invalid_client", "invalid_grant"} <= reasons


def test_oauth_store_down_is_503_temporarily_unavailable(env):
    kv, person, shop = env["kv"], env["sign_in"](), env["identity"].add_client()
    verifier, challenge = pkce()
    kv.writes_down = True
    assert oauth_error(authorize(env, person, shop, challenge=challenge)) == (503, "temporarily_unavailable")
    kv.writes_down = False
    code = issued_code(authorize(env, person, shop, challenge=challenge))
    kv.reads_down = True
    assert oauth_error(exchange(env, shop, code, verifier)) == (503, "temporarily_unavailable")
    kv.reads_down = False
    env["identity"].down = True
    assert oauth_error(exchange(env, shop, code, verifier)) == (503, "temporarily_unavailable")
    env["identity"].down = False
    kv.writes_down = True  # cannot claim the code
    assert oauth_error(exchange(env, shop, code, verifier)) == (503, "temporarily_unavailable")
    kv.writes_down = False
    assert _app_sessions(env, shop) == []
    assert exchange(env, shop, code, verifier).status_code == 200  # nothing was used up


def test_oauth_records_carry_no_codes_tokens_or_personal_values(env, caplog):
    caplog.set_level(logging.DEBUG)
    person, shop = _person(env), env["identity"].add_client()
    tokens = signed_in_to(env, person, shop, state="state-Zq9", nonce="nonce-Zq9")
    refreshed = token(env, grant_type="refresh_token", refresh_token=tokens["refresh_token"],
                      client_id=shop["client_id"]).json()
    assert oauth_error(exchange(env, shop, tokens["code"], tokens["verifier"])) == (400, "invalid_grant")
    # A confidential application and an agent authenticate with client assertions; the agent's is replayed.
    ledger_key, ledger_jwk = keypair()
    ledger = env["identity"].add_client(client_type="confidential", jwks=[ledger_jwk])
    signed = [assertion(env, ledger_key, ledger["client_id"])]
    confidential = signed_in_to(env, person, ledger, key=ledger_key)
    ledger_refreshed = token(env, grant_type="refresh_token", refresh_token=confidential["refresh_token"],
                             client_id=ledger["client_id"], **client_auth(signed[0])).json()
    agent_key, agent_jwk = keypair()
    agent = env["identity"].add_agent(jwk=agent_jwk)
    signed += [assertion(env, agent_key, agent["client_id"])]
    agent_token = token(env, grant_type="client_credentials", client_id=agent["client_id"],
                        **client_auth(signed[-1])).json()
    replayed = token(env, grant_type="client_credentials", client_id=agent["client_id"], **client_auth(signed[-1]))
    assert oauth_error(replayed) == (401, "invalid_client")
    stored = json.dumps(rows(env, "select type, data from event_outbox"), default=str)
    secrets_ = [tokens["code"], tokens["verifier"], tokens["access_token"], tokens["id_token"],
                tokens["refresh_token"], refreshed["access_token"], refreshed["refresh_token"], "state-Zq9",
                "nonce-Zq9", confidential["code"], confidential["verifier"], confidential["access_token"],
                confidential["refresh_token"], ledger_refreshed["access_token"], ledger_refreshed["refresh_token"],
                agent_token["access_token"]]
    for one in signed:  # each assertion, its signature and its jti
        secrets_ += [one, one.rsplit(".", 1)[1], claims(one)["jti"]]
    sessions = json.dumps(rows(env, "select * from sessions"), default=str)
    for secret in secrets_:
        assert secret not in stored and secret not in caplog.text and secret not in sessions
    for audit in events(env, "audit.recorded"):
        assert audit["resource_id"] != person["identity_id"], audit["action"]
        assert person["identity_id"] not in json.dumps(audit["details"]), audit["action"]
        assert "app.example" not in json.dumps(audit) and "example.com" not in json.dumps(audit).lower()


def test_auth_time_is_the_sign_in_not_the_authorization(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    env["clock"].offset = 3600  # an hour after signing in to AALAI, the person allows an application
    id_claims = claims(signed_in_to(env, person, shop)["id_token"])
    started = session(env, person["session_id"])["created_at"]
    assert id_claims["auth_time"] == int(started.timestamp()) and id_claims["iat"] >= id_claims["auth_time"] + 3600
