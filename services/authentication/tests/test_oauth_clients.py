"""Applications and agents at the token endpoint: private_key_jwt client authentication, client
credentials, refreshing application sessions, and what an application's token may not do."""
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from aalai_authentication.sessions import rotate
from aalai_common.access import AccessClass, StaticAuthz, access
from aalai_common.context import RequestContext
from aalai_common.ids import new_id
from aalai_common.tokens import JwksCache, Principal, SessionRevocations, TokenVerifier
from aalai_common.uow import unit_of_work

from oauth_helpers import (ASSERTION_TYPE, assertion, audits, authorize, bearer, claims, client_auth, exchange,
                           issued_code, keypair, oauth_error, pkce, platform_error, revoked, rows, session,
                           signed_in_to, token, token_endpoint)


MFA = ("otp", "totp", "mfa")


def _confidential(env):
    key, jwk = keypair()
    return key, env["identity"].add_client(client_type="confidential", jwks=[jwk], name="Ledger")


def _agent(env):
    key, jwk = keypair()
    return key, env["identity"].add_agent(jwk=jwk)


def _client_credentials(env, client: dict, key, **over):
    return token(env, grant_type="client_credentials", client_id=client["client_id"],
                 **client_auth(assertion(env, key, client["client_id"])), **over)


def _refresh(env, app: dict, refresh_token: str, **over):
    return token(env, grant_type="refresh_token", refresh_token=refresh_token, client_id=app["client_id"], **over)


def _platform_verifier(env) -> TokenVerifier:
    client = env["client"]
    return TokenVerifier(env["settings"].auth_issuer, "aalai-platform",
                         JwksCache(lambda: client.get("/.well-known/jwks.json").json()), SessionRevocations(env["kv"]))


# Client authentication


def test_confidential_client_requires_valid_private_key_jwt(env):
    person = env["sign_in"]()
    key, ledger = _confidential(env)
    cid = ledger["client_id"]
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, ledger, challenge=challenge))
    other_key, _ = keypair()
    p384 = ec.generate_private_key(ec.SECP384R1())
    sign = lambda **over: assertion(env, key, cid, **over)  # noqa: E731
    refused = {
        "no assertion": {},
        "assertion type only": {"client_assertion_type": ASSERTION_TYPE},
        "assertion only": {"client_assertion": sign()},
        "another assertion type": {"client_assertion_type": "urn:x:other", "client_assertion": sign()},
        "a client secret": {"client_secret": "s3cret", **client_auth(sign())},
        "another key": client_auth(assertion(env, other_key, cid)),
        "ES384": client_auth(assertion(env, p384, cid, alg="ES384")),
        "HS256": client_auth(jwt.encode({"iss": cid, "sub": cid, "aud": env["settings"].auth_issuer}, "k" * 32,
                                        algorithm="HS256")),
        "unsigned": client_auth(jwt.encode({"iss": cid, "sub": cid, "aud": env["settings"].auth_issuer}, None,
                                           algorithm="none")),
        "another iss": client_auth(sign(iss=new_id("app"))),
        "another sub": client_auth(sign(sub=new_id("app"))),
        "no sub": client_auth(sign(sub=None)),
        "the token endpoint as aud": client_auth(sign(aud=token_endpoint(env))),
        "an aud array": client_auth(sign(aud=[env["settings"].auth_issuer])),
        "a forged host's aud": client_auth(sign(aud="http://evil.example")),
        "no aud": client_auth(sign(aud=None)),
        "expired": client_auth(sign(exp_in=-1)),
        "too long-lived": client_auth(sign(exp_in=360)),
        "no exp": client_auth(sign(exp=None)),
        "not yet valid": client_auth(sign(nbf=int(env["clock"]()) + 120)),
        "no jti": client_auth(sign(jti=None)),
        "a long jti": client_auth(sign(jti="j" * 300)),
        "garbage": client_auth("not.a.jwt"),
        "too long": client_auth("x" * 5000),
    }
    for why, auth in refused.items():
        assert oauth_error(exchange(env, ledger, code, verifier, **auth)) == (401, "invalid_client"), why
    # The audience comes from settings, never from a request header.
    forged = env["client"].post(
        "/v1/oauth/token", headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"},
        data={"grant_type": "authorization_code", "code": code, "redirect_uri": ledger["redirect_uris"][0],
              "client_id": cid, "code_verifier": verifier,
              **client_auth(sign(aud="http://evil.example"))})
    assert oauth_error(forged) == (401, "invalid_client")
    assert rows(env, "select 1 from sessions where client_id = :c", c=cid) == []  # the code is not used up

    ok = exchange(env, ledger, code, verifier, **client_auth(sign(exp_in=300)))
    assert ok.status_code == 200, ok.text
    # Refreshing a confidential client's session needs its assertion too.
    refresh_token = ok.json()["refresh_token"]
    assert oauth_error(_refresh(env, ledger, refresh_token)) == (401, "invalid_client")
    again = _refresh(env, ledger, refresh_token, **client_auth(sign()))
    assert again.status_code == 200, again.text
    # client_id may be left to the assertion (RFC 7523 §3.1).
    left_out = token(env, grant_type="refresh_token", refresh_token=again.json()["refresh_token"],
                     **client_auth(sign()))
    assert left_out.status_code == 200, left_out.text


def test_client_assertion_aud_array_rejected(env):
    """``aud`` is one string: an array is refused even when it names this issuer, or the token endpoint."""
    key, agent = _agent(env)
    issuer, cid = env["settings"].auth_issuer, agent["client_id"]
    for aud in ([issuer], [issuer, "https://other-as.example"], [token_endpoint(env), issuer],
                [token_endpoint(env)], []):
        signed = assertion(env, key, cid, aud=aud)
        assert oauth_error(token(env, grant_type="client_credentials", client_id=cid, **client_auth(signed))) == \
            (401, "invalid_client"), aud
    assert rows(env, "select 1 from sessions where identity_id = :c", c=cid) == []


def test_client_assertion_aud_token_endpoint_rejected(env):
    """The token endpoint's URL is not the audience: only the issuer identifier is (RFC 7523 bis)."""
    key, agent = _agent(env)
    cid = agent["client_id"]
    for aud in (token_endpoint(env), token_endpoint(env) + "/", env["settings"].auth_issuer + "/"):
        signed = assertion(env, key, cid, aud=aud)
        assert oauth_error(token(env, grant_type="client_credentials", client_id=cid, **client_auth(signed))) == \
            (401, "invalid_client"), aud


def test_client_assertion_aud_issuer_accepted(env):
    key, agent = _agent(env)
    cid, issuer = agent["client_id"], env["settings"].auth_issuer
    assert issuer == env["client"].get("/.well-known/openid-configuration").json()["issuer"]
    signed = assertion(env, key, cid, aud=issuer)
    resp = token(env, grant_type="client_credentials", client_id=cid, **client_auth(signed))
    assert resp.status_code == 200, resp.text
    assert claims(resp.json()["access_token"])["sub"] == cid


def test_client_assertion_jti_replay_rejected(env):
    key, agent = _agent(env)
    signed = assertion(env, key, agent["client_id"])
    first = token(env, grant_type="client_credentials", client_id=agent["client_id"], **client_auth(signed))
    assert first.status_code == 200, first.text
    replayed = token(env, grant_type="client_credentials", client_id=agent["client_id"], **client_auth(signed))
    assert oauth_error(replayed) == (401, "invalid_client")
    assert _client_credentials(env, agent, key).status_code == 200  # a fresh jti
    # A jti is the client's own: another client may use the same one.
    other_key, other = _agent(env)
    same_jti = assertion(env, other_key, other["client_id"], jti=claims(signed)["jti"])
    assert token(env, grant_type="client_credentials", client_id=other["client_id"],
                 **client_auth(same_jti)).status_code == 200
    env["kv"].writes_down = True
    assert oauth_error(_client_credentials(env, agent, key)) == (503, "temporarily_unavailable")


def test_inactive_client_rejected(env):
    person = env["sign_in"]()
    shop = env["identity"].add_client()
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, shop, challenge=challenge))
    tokens = signed_in_to(env, person, shop)
    key, agent = _agent(env)
    for client in (shop, agent):
        env["identity"].set_status(client["client_id"], "suspended")
    assert oauth_error(authorize(env, person, shop, challenge=challenge)) == (400, "invalid_client")
    assert oauth_error(exchange(env, shop, code, verifier)) == (401, "invalid_client")
    assert oauth_error(_refresh(env, shop, tokens["refresh_token"])) == (401, "invalid_client")
    assert oauth_error(_client_credentials(env, agent, key)) == (401, "invalid_client")
    env["identity"].set_status(shop["client_id"], "active")
    assert exchange(env, shop, code, verifier).status_code == 200  # refused, not used up


def test_public_client_cannot_use_client_credentials(env):
    key, jwk = keypair()
    for public in (env["identity"].add_client(), env["identity"].add_client(jwks=[jwk])):  # with a key or not
        resp = _client_credentials(env, public, key)
        assert oauth_error(resp) == (400, "unauthorized_client")
        bare = token(env, grant_type="client_credentials", client_id=public["client_id"])
        assert oauth_error(bare) == (400, "unauthorized_client")
    # A public client authenticates with nothing but PKCE: an assertion from one is refused.
    person, shop = env["sign_in"](), env["identity"].add_client(jwks=[jwk])
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, shop, challenge=challenge))
    sent = exchange(env, shop, code, verifier, **client_auth(assertion(env, key, shop["client_id"])))
    assert oauth_error(sent) == (401, "invalid_client")
    # An agent is never redirected to, so it signs nobody in with a code, nor refreshes.
    agent_key, agent = _agent(env)
    assert oauth_error(authorize(env, person, agent, challenge=challenge, redirect_uri="https://agent.example/cb")) \
        == (400, "invalid_client")
    for grant in ({"grant_type": "authorization_code", "code": "x"}, {"grant_type": "refresh_token",
                                                                       "refresh_token": "x"}):
        resp = token(env, client_id=agent["client_id"], **grant,
                     **client_auth(assertion(env, agent_key, agent["client_id"])))
        assert oauth_error(resp) == (400, "unauthorized_client")


# Client credentials


def test_agent_client_credentials_token_has_kind_agent_and_no_scopes(env):
    key, agent = _agent(env)
    aid = agent["client_id"]
    resp = _client_credentials(env, agent, key)
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    body = resp.json()
    assert set(body) == {"access_token", "token_type", "expires_in"} and body["expires_in"] == 600
    token_claims = claims(body["access_token"])
    assert set(token_claims) == {"iss", "aud", "sub", "iat", "exp", "jti", "aalai_kind", "sid", "client_id", "azp"}
    assert (token_claims["sub"], token_claims["aalai_kind"], token_claims["client_id"], token_claims["azp"]) == \
        (aid, "agent", aid, aid)  # no scope, no amr, no act
    assert _platform_verifier(env).verify(body["access_token"]) == Principal(
        sub=aid, kind="agent", sid=token_claims["sid"], client_id=aid)
    row = session(env, token_claims["sid"])
    assert (row["identity_id"], row["device_id"], row["client_id"], row["amr"], row["scope"]) == \
        (aid, None, aid, [], None)
    assert row["expires_at"] == datetime.fromtimestamp(token_claims["exp"], timezone.utc)  # ends with its token
    assert rows(env, "select 1 from refresh_tokens where session_id = :s", s=row["id"]) == []
    [issued] = audits(env, "auth.client_credentials.issued")
    assert (issued["actor_id"], issued["actor_type"], issued["resource_type"], issued["resource_id"]) == \
        (aid, "agent", "session", row["id"])
    assert oauth_error(_client_credentials(env, agent, key, scope="openid")) == (400, "invalid_scope")

    # A confidential application gets one too, as an application.
    app_key, ledger = _confidential(env)
    app_claims = claims(_client_credentials(env, ledger, app_key).json()["access_token"])
    assert (app_claims["sub"], app_claims["aalai_kind"]) == (ledger["client_id"], "application")

    # It can be revoked: the agent may sign itself out, and the sweeper ends it when its token does.
    assert env["client"].post("/v1/auth/logout", headers=bearer(body["access_token"])).status_code == 204
    assert revoked(env, row["id"]) and session(env, row["id"])["revoke_reason"] == "logout"
    later = claims(_client_credentials(env, agent, key).json()["access_token"])["sid"]
    assert env["app"].state.sweeper.run_once(env["now"]() + timedelta(seconds=598)) == 0
    assert env["app"].state.sweeper.run_once(env["now"]() + timedelta(seconds=601)) == 2  # the agent's, the app's
    assert session(env, later)["revoke_reason"] == "expired"


# Refreshing application sessions


def test_scope_kept_on_refresh(env):
    person, shop = env["sign_in"](), env["identity"].add_client()
    tokens = signed_in_to(env, person, shop)
    sid = claims(tokens["access_token"])["sid"]
    assert session(env, sid)["scope"] == "openid"
    resp = _refresh(env, shop, tokens["refresh_token"])
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    body = resp.json()
    assert set(body) == {"access_token", "refresh_token", "token_type", "expires_in"}
    refreshed = claims(body["access_token"])
    assert (refreshed["scope"], refreshed["sid"], refreshed["client_id"], refreshed["sub"]) == \
        ("openid", sid, shop["client_id"], person["identity_id"])
    with unit_of_work(env["db"], RequestContext.system("authentication")) as uow:
        rotation = rotate(uow, body["refresh_token"], client_id=shop["client_id"], now=env["now"](),
                          settings=env["settings"])
    assert rotation.scope == "openid"
    # AALAI's own sessions keep no scope, and their tokens carry none.
    first_party = env["client"].post("/v1/auth/token", json={"refresh_token": person["refresh_token"]}).json()
    assert "scope" not in claims(first_party["access_token"])
    assert session(env, person["session_id"])["scope"] is None


def test_app_session_cannot_refresh_at_first_party_endpoint(env):
    person, shop, other = env["sign_in"](), env["identity"].add_client(), env["identity"].add_client()
    tokens = signed_in_to(env, person, shop)
    resp = env["client"].post("/v1/auth/token", json={"refresh_token": tokens["refresh_token"]})
    assert platform_error(resp) == (401, "invalid_refresh_token")
    assert oauth_error(_refresh(env, other, tokens["refresh_token"])) == (400, "invalid_grant")  # another app's
    refusal = token(env, grant_type="refresh_token", refresh_token=tokens["refresh_token"])  # no client named
    assert oauth_error(refusal) == (401, "invalid_client")
    # AALAI's own refresh token does nothing at the applications' endpoint.
    assert oauth_error(_refresh(env, shop, person["refresh_token"])) == (400, "invalid_grant")
    assert _refresh(env, shop, tokens["refresh_token"]).status_code == 200  # none of that used it up
    # A rotated token presented again: just now is a refusal; later it ends the session (Task 7 rules).
    assert oauth_error(_refresh(env, shop, tokens["refresh_token"])) == (400, "invalid_grant")
    env["clock"].offset = 60
    assert oauth_error(_refresh(env, shop, tokens["refresh_token"])) == (400, "invalid_grant")
    sid = claims(tokens["access_token"])["sid"]
    assert session(env, sid)["revoke_reason"] == "refresh_token_reuse"


def test_qr_app_session_refreshes_at_oauth_token(env):
    c, person, shop = env["client"], env["sign_in"](), env["identity"].add_client(name="Asha's Bakery")
    qr = c.post("/v1/auth/qr/session", json={"client_id": shop["client_id"]}).json()
    approved = c.post("/v1/auth/qr/approve", json={"qr_payload": qr["qr_payload"], "decision": "approve"},
                      headers=person["auth"])
    assert approved.status_code == 200, approved.text
    polled = c.post("/v1/auth/qr/poll", json={"qr_session_id": qr["qr_session_id"],
                                              "poll_secret": qr["poll_secret"]}).json()
    refused = c.post("/v1/auth/token", json={"refresh_token": polled["refresh_token"]})
    assert platform_error(refused) == (401, "invalid_refresh_token")
    resp = _refresh(env, shop, polled["refresh_token"])
    assert resp.status_code == 200, resp.text
    refreshed = claims(resp.json()["access_token"])
    assert (refreshed["sid"], refreshed["client_id"], refreshed["amr"]) == (polled["session_id"], shop["client_id"],
                                                                            ["qr"])
    assert "scope" not in refreshed  # a QR sign-in asked for none


# What an application's token may not do


def test_application_token_cannot_authorize_or_manage_sessions(env):
    c, person = env["client"], env["sign_in"]()
    shop = env["identity"].add_client()
    tokens = signed_in_to(env, person, shop)
    app_sid = claims(tokens["access_token"])["sid"]
    key, agent = _agent(env)
    agent_token = _client_credentials(env, agent, key).json()["access_token"]
    delegated = env["app"].state.issuer.access_token(sub=person["identity_id"], kind="user",
                                                     sid=person["session_id"], act=agent["client_id"], amr=["otp"])
    _, challenge = pkce()
    calls = [("POST", "/v1/oauth/authorize", {"client_id": shop["client_id"], "redirect_uri": shop["redirect_uris"][0],
                                              "response_type": "code", "scope": "openid", "state": "s",
                                              "code_challenge": challenge, "code_challenge_method": "S256"}),
             ("GET", "/v1/auth/sessions", None),
             ("DELETE", f"/v1/auth/sessions/{person['session_id']}", None),
             ("POST", "/v1/auth/sessions:revoke-all", {"except_current": False})]
    for auth in (bearer(tokens["access_token"]), bearer(agent_token), bearer(delegated)):
        for method, path, body in calls:
            resp = c.request(method, path, json=body, headers=auth)
            assert platform_error(resp) == (403, "user_required"), (method, path)
    assert len(audits(env, "auth.oauth.code_issued")) == 1  # the person's own, for signed_in_to
    assert session(env, person["session_id"])["revoked_at"] is None and not revoked(env, person["session_id"])

    # The person sees and may end the application's session; the application may end only its own.
    listed = c.get("/v1/auth/sessions", headers=person["auth"]).json()
    assert {s["id"]: s["client_id"] for s in listed} == {person["session_id"]: None, app_sid: shop["client_id"]}
    assert c.post("/v1/auth/logout", headers=bearer(tokens["access_token"])).status_code == 204
    assert revoked(env, app_sid) and not revoked(env, person["session_id"])
    other = signed_in_to(env, person, shop)
    other_sid = claims(other["access_token"])["sid"]
    assert c.delete(f"/v1/auth/sessions/{other_sid}", headers=person["auth"]).status_code == 204
    assert session(env, other_sid)["revoke_reason"] == "user_revoked"


class _RecordingAuthz(StaticAuthz):
    def __init__(self, rules):
        super().__init__(rules)
        self.asked = []

    def check(self, principal, permission, tenant_id, resource=None):
        self.asked.append(principal.sub)
        return super().check(principal, permission, tenant_id, resource)


def test_application_bound_token_reaches_only_opted_in_routes(env, monkeypatch):
    """A person's token held by an application reaches userinfo and logout only: every other SELF, TENANT
    or PLATFORM route refuses it, even when the person signed in with MFA. A client's own token is itself."""
    app, c, person = env["app"], env["client"], env["sign_in"](amr=MFA)
    shop = env["identity"].add_client()
    app_token = signed_in_to(env, person, shop)["access_token"]
    assert claims(app_token)["amr"] == list(MFA) and claims(app_token)["client_id"] == shop["client_id"]
    key, agent = _agent(env)
    agent_token = _client_credentials(env, agent, key).json()["access_token"]
    assert claims(agent_token)["sub"] == claims(agent_token)["client_id"] == agent["client_id"]

    def own(ctx: RequestContext = access(AccessClass.SELF)):
        return {"sub": ctx.principal.sub}

    def admin(ctx: RequestContext = access(AccessClass.PLATFORM, "platform.probe.read")):
        return {"ok": True}

    app.add_api_route("/v1/probe/self", own, methods=["GET"])
    app.add_api_route("/v1/probe/platform", admin, methods=["GET"])
    authz = _RecordingAuthz({(person["identity_id"], None): {"platform.probe.read"}})
    monkeypatch.setattr(app.state, "authz", authz, raising=False)

    assert c.get("/v1/probe/platform", headers=person["auth"]).status_code == 200  # the person, with MFA
    assert platform_error(c.get("/v1/probe/platform", headers=bearer(app_token))) == (403, "user_required")
    assert authz.asked == [person["identity_id"]]  # the application's token never reached it
    assert c.get("/v1/probe/self", headers=person["auth"]).json() == {"sub": person["identity_id"]}
    assert platform_error(c.get("/v1/probe/self", headers=bearer(app_token))) == (403, "user_required")
    assert c.get("/v1/probe/self", headers=bearer(agent_token)).json() == {"sub": agent["client_id"]}

    # The two routes that opt in.
    info = c.get("/v1/oauth/userinfo", headers=bearer(app_token))
    assert info.status_code == 200 and set(info.json()) == {"sub", "aalai_did"}
    assert c.post("/v1/auth/logout", headers=bearer(app_token)).status_code == 204
    assert revoked(env, claims(app_token)["sid"]) and not revoked(env, person["session_id"])
