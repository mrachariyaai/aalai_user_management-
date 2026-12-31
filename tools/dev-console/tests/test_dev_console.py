"""The dev console: dev-only, loopback-only, and it calls services as they call each other."""
from __future__ import annotations

import json
import logging
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from aalai_common.config import REPO_ROOT
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceKeyRegistry, ServiceVerifier, generate_service_keys
from aalai_common.testing import TestIssuer
from aalai_dev_console import __version__
from aalai_dev_console.main import build_app
from aalai_dev_console.settings import DevConsoleSettings
from aalai_identity import MIGRATIONS_DIR
from aalai_identity.main import build_app as build_identity
from aalai_identity.settings import IdentitySettings

SERVICES = ["gateway", "identity", "authentication", "authorization", "audit", "events"]
BASE_URL = "http://127.0.0.1:3199"


@pytest.fixture
def dev(tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(SERVICES, keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in SERVICES}))
    return DevConsoleSettings(env="test", keys_dir=keys, services_file=services,
                              gateway_url="http://gateway.test")


class Upstream(httpx.MockTransport):
    """Records what the console sends; answers with ``reply``."""

    def __init__(self, reply=None):
        self.sent: list[httpx.Request] = []
        self.reply = reply or (lambda request: httpx.Response(200, json={"ok": True}))

        def handle(request):
            self.sent.append(request)
            return self.reply(request)

        super().__init__(handle)


def console(settings, transport=None) -> TestClient:
    return TestClient(build_app(settings, transport=transport or Upstream()), base_url=BASE_URL,
                      raise_server_exceptions=False)


def call(client, **over):
    body = {"target": "identity", "method": "GET", "path": "/internal/v1/identities/x",
            "body": None, "as": "authentication", **over}
    return client.post("/api/call", json=body)


def test_refuses_to_build_in_prod(dev):
    with pytest.raises(RuntimeError, match="the dev console runs only in dev or test"):
        build_app(dev.model_copy(update={"env": "prod"}))


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "::", ""])
def test_refuses_non_loopback_host(dev, host):
    with pytest.raises(RuntimeError, match="loopback"):
        build_app(dev.model_copy(update={"host": host}))


def test_page_is_branded_and_uses_no_external_assets(dev):
    client = console(dev)
    page = client.get("/")
    assert page.status_code == 200 and "AALAI Dev Console" in page.text
    for asset in ("/static/app.js", "/static/oidc.js", "/static/status.js", "/static/style.css"):
        assert client.get(asset).status_code == 200
    assert client.get("/healthz").json() == {"status": "ok"}
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    files = [f for f in static.iterdir() if f.is_file()]
    assert len(files) == 5
    for f in files:
        text = f.read_text()
        assert "http://" not in text and "https://" not in text, f.name
        assert "innerHTML" not in text and "localStorage" not in text and "sessionStorage" not in text
        assert "document.cookie" not in text and "indexedDB" not in text  # tokens stay in page memory


def test_every_form_names_a_call_the_page_knows():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    forms = set(re.findall(r'data-call="([A-Za-z]+)"', (static / "index.html").read_text()))
    calls = set(re.findall(r"^  ([A-Za-z]+): \(", (static / "app.js").read_text(), re.MULTILINE))
    assert {"discovery", "jwks", "refreshToken"} <= forms  # Sessions & tokens
    assert {"myProfile", "myDevices", "mySessions", "logout"} <= forms  # My account
    assert forms <= calls


def test_passkeys_tab_says_to_open_the_console_at_localhost():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="Passkeys">'):]
    section = section[:section.index("</section>")]
    assert "localhost:3199" in section  # the RP ID is localhost: 127.0.0.1 cannot hold its passkeys
    assert {"myAuthenticators", "deletePasskey"} <= set(re.findall(r'data-call="([A-Za-z]+)"', section))
    for used in ("navigator.credentials.create", "navigator.credentials.get", "/v1/auth/passkeys/register/options",
                 "/v1/auth/passkeys/register/verify", "/v1/auth/passkeys/login/options",
                 "/v1/auth/passkeys/login/verify", 'location.hostname !== "localhost"'):
        assert used in script, used


def test_my_account_tab_removes_identifiers_through_authentication():
    """Removing an identifier is a factor change, which authentication guards: identity has no public route."""
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    assert 'removeIdentifier: (f) => mine("DELETE", `/v1/auth/identifiers/${segment(f.id)}`)' in script
    assert "DELETE /v1/auth/identifiers/{credential_id}" in page
    for gone in (page, script):
        assert "/v1/identity/me/identifiers" not in gone


def test_user_profile_tab_reads_the_account_through_the_gateway():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="User profile" data-needs-sign-in>'):]
    section = section[:section.index("</section>")]
    assert set(re.findall(r'data-call="([A-Za-z]+)"', section)) == {"myAccount", "editAccount", "editPreferences"}
    assert 'myAccount: () => mine("GET", "/v1/users/me")' in script
    assert "GET /v1/users/me" in section


def test_user_profile_tab_edits_account_and_preferences():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="User profile" data-needs-sign-in>'):]
    section = section[:section.index("</section>")]
    assert "PATCH /v1/users/me" in section and "PATCH /v1/users/me/preferences" in section
    for name in ("display_name", "clear_name", "preferred_language", "channels", "quiet_start", "quiet_end",
                 "timezone", "quiet_off", "opt_outs"):
        assert f'name="{name}"' in section, name
    assert 'mine("PATCH", "/v1/users/me", body)' in script
    assert 'mine("PATCH", "/v1/users/me/preferences", body)' in script
    raw = page[page.index('data-call="raw"'):]
    assert "<option>PATCH</option>" in raw[:raw.index("</form>")]


def test_dependents_tab_adds_and_lists_minors():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="Dependents" data-needs-sign-in>'):]
    section = section[:section.index("</section>")]
    assert {"addDependent", "myDependents", "editDependent"} <= set(re.findall(r'data-call="([A-Za-z]+)"', section))
    assert "verified mobile" in section  # the guardian check of Phase 1
    for route in ("POST /v1/users/me/dependents", "GET /v1/users/me/dependents",
                  "PATCH /v1/users/me/dependents/{link_id}"):
        assert route in section, route
    for name in ("display_name", "preferred_language", "evidence_method", "evidence_adult", "evidence_guardian",
                 "link_id"):
        assert f'name="{name}"' in section, name
    add = script[script.index("  addDependent: "):]
    add = add[:add.index("\n  },")]
    assert 'mine("POST", "/v1/users/me/dependents", body)' in add
    assert "guardian_evidence: {" in add
    for evidence in ("method: f.evidence_method", "adult: Boolean(f.evidence_adult)",
                     "guardian: Boolean(f.evidence_guardian)"):
        assert evidence in add, evidence
    assert 'myDependents: () => mine("GET", "/v1/users/me/dependents")' in script
    edit = script[script.index("  editDependent: "):]
    edit = edit[:edit.index("\n  },")]
    assert 'mine("PATCH", `/v1/users/me/dependents/${segment(f.link_id)}`, body)' in edit
    assert "null" not in edit  # a dependent's name cannot be cleared


def test_dependents_tab_invites_and_accepts_family_delegates():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="Dependents" data-needs-sign-in>'):]
    section = section[:section.index("</section>")]
    assert set(re.findall(r'data-call="([A-Za-z]+)"', section)) == {
        "addDependent", "myDependents", "editDependent",
        "inviteDelegate", "acceptDelegation", "myDelegations", "endDelegation"}
    assert section.index("Family delegates") < section.index('data-call="inviteDelegate"')
    for route in ("POST /v1/users/me/delegations", "POST /v1/users/me/delegations:accept",
                  "GET /v1/users/me/delegations", "DELETE /v1/users/me/delegations/{id}"):
        assert route in section, route
    for said in ("shown this once", "72 hours", "invite_not_found", "dep_", "dli_"):
        assert said in section, said
    for name in ("invite_code", "id"):
        assert f'name="{name}"' in section, name
    assert 'inviteDelegate: () => mine("POST", "/v1/users/me/delegations", {})' in script
    # The code travels in the body only: a path is logged on its way.
    assert ('acceptDelegation: (f) => mine("POST", "/v1/users/me/delegations:accept",'
            ' { invite_code: f.invite_code.trim() })') in script
    assert 'myDelegations: () => mine("GET", "/v1/users/me/delegations")' in script
    assert 'endDelegation: (f) => mine("DELETE", `/v1/users/me/delegations/${segment(f.id)}`)' in script
    calls = script[script.index("const CALLS = {"):script.index("function show(")]
    templates = re.findall(r"`[^`]*`", calls)  # left to right, so each match is one template literal
    assert templates and not any("invite_code" in template for template in templates)  # no path holds a code


def test_vault_sections_tab_records_as_data_vault():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="Vault sections">'):]  # a service's call: no sign-in
    section = section[:section.index("</section>")]
    assert re.findall(r'data-call="([A-Za-z]+)"', section) == ["recordSection"]
    assert "PUT /internal/v1/vault-sections" in section and '"Act as" to data-vault' in section
    for name in ("identity_id", "section", "version"):
        assert f'name="{name}"' in section, name
    for section_name in ("basic", "lifestyle", "shopping", "location", "family"):
        assert f"<option>{section_name}</option>" in section, section_name
    call = script[script.index("  recordSection: "):]
    call = call[:call.index("}),")]
    assert 'target: "user-profile", method: "PUT", path: "/internal/v1/vault-sections"' in call
    assert "version: Number(f.version)" in call


def test_mfa_tab_enrols_totp_and_sign_in_answers_the_mfa_step():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="MFA" data-needs-sign-in>'):]
    section = section[:section.index("</section>")]
    assert {"confirmTotp", "removeTotp"} <= set(re.findall(r'data-call="([A-Za-z]+)"', section))
    for shown in ('id="totp-secret"', 'id="totp-uri"', 'id="recovery-codes"'):  # as text, for typing in
        assert shown in section, shown
    sign_in = page[page.index('<section data-title="Sign in">'):]
    assert 'id="mfa-verify-form"' in sign_in[:sign_in.index("</section>")]
    for used in ("/v1/auth/totp/enroll", "/v1/auth/totp/confirm", "/v1/auth/recovery-codes", "/v1/auth/mfa/verify",
                 '"mfa_required"', "mfaToken", '"reauthentication_required"',
                 "sign in again to add a first factor"):
        assert used in script, used


def test_qr_login_tab_plays_both_sides():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    section = page[page.index('<section data-title="QR login">'):]
    section = section[:section.index("</section>")]
    # The browser's side shows the payload as text, the approver's side takes it pasted in.
    for shown in ('id="qr-create-form"', 'id="qr-payload"', 'id="qr-poll-form"', 'id="qr-answer-form"',
                  'name="qr_payload"', 'id="qr-approve"', 'id="qr-deny"'):
        assert shown in section, shown
    for used in ("/v1/auth/qr/session", "/v1/auth/qr/poll", "/v1/auth/qr/inspect", "/v1/auth/qr/approve",
                 "qrSession.pollSecret", 'reply.body.status === "approved"'):  # its tokens: the page's sign-in
        assert used in script, used


def test_recovery_tab_recovers_by_code_and_through_a_second_channel():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "app.js").read_text()
    assert '<section data-title="Recovery" data-needs-sign-in>' not in page  # for someone who cannot sign in
    section = page[page.index('<section data-title="Recovery">'):]
    section = section[:section.index("</section>")]
    for shown in ('id="recovery-code-form"', 'name="recovery_code"', 'id="recovery-send-form"',
                  'id="recovery-verify-form"', 'name="otp_id"'):
        assert shown in section, shown
    # By code: an identifier and a recovery code. Through a second channel: the MFA token the Sign in tab
    # keeps, a code sent for recovery with it (read from the dev inbox), then the verify. Either signs in.
    for used in ("/v1/auth/recovery/verify", 'purpose: "recovery"', "mfa_token: mfaToken", "recovery_code:",
                 "identifier: {", "recoverWithCode", "recoverThroughSecondChannel", "newestCode(destination)"):
        assert used in script, used
    recover = script[script.index("async function recoverWithCode"):]
    assert "signedIn(reply.body)" in recover[:recover.index("function setUpRecovery")]
    # A passkey holder's sign-in with a code keeps the recovery-only MFA token that comes with its session.
    verify = script[script.index("async function verifyCode"):]
    verify = verify[:verify.index("async function verifySecondFactor")]
    assert verify.index("signedIn(reply.body);") < verify.index("if (reply.body.mfa_token) mfaToken = reply.body.mfa_token;")


def test_oidc_tab_runs_the_code_flow_and_client_credentials():
    static = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"
    page, script = (static / "index.html").read_text(), (static / "oidc.js").read_text()
    assert page.index('<script src="/static/app.js"></script>') < page.index('<script src="/static/oidc.js"></script>')
    section = page[page.index('<section data-title="OIDC">'):]
    section = section[:section.index("</section>")]
    for shown in ('id="oidc-pkce-form"', 'id="oidc-verifier"', 'id="oidc-challenge"', 'id="oidc-authorize-form"',
                  'id="oidc-redirect-to"', 'id="oidc-exchange-form"', 'id="oidc-id-token-claims"',
                  'id="oidc-userinfo"', 'id="oidc-client-credentials-form"', "not verified"):
        assert shown in section, shown
    # PKCE with WebCrypto (S256 only); the person's own token authorizes; the code is exchanged form-encoded;
    # client credentials are signed with the key from the "Applications & agents" key helper.
    for used in ("crypto.getRandomValues", 'crypto.subtle.digest("SHA-256"', 'code_challenge_method: "S256"',
                 'mine("POST", "/v1/oauth/authorize"', "/v1/oauth/token", "form:", 'grant_type: "authorization_code"',
                 "/v1/oauth/userinfo", 'grant_type: "client_credentials"', "proofKeys.privateKey",
                 "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "data.body.issuer", "textContent"):
        assert used in script, used
    # A client assertion's audience is the issuer identifier, from discovery; never the token endpoint's URL.
    assert "aud: await platformIssuer()" in script and "token_endpoint" not in script
    assert "innerHTML" not in script and "eval(" not in script
    app = (static / "app.js").read_text()
    assert "if (request.form) call.form = request.form;" in app  # makeCall passes a form through


def test_call_sends_a_form_encoded_body(dev):
    upstream = Upstream()
    client = console(dev, upstream)
    form = {"grant_type": "authorization_code", "code": "c&d=e", "redirect_uri": "x y"}
    resp = call(client, target="gateway", method="POST", path="/v1/oauth/token", form=form, **{"as": None})
    assert resp.status_code == 200, resp.text
    [sent] = upstream.sent
    assert sent.headers["content-type"] == "application/x-www-form-urlencoded"
    assert sent.content == b"grant_type=authorization_code&code=c%26d%3De&redirect_uri=x+y"
    assert "authorization" not in sent.headers
    both = call(client, target="gateway", method="POST", path="/v1/oauth/token", form=form, body={"a": 1},
                **{"as": None})
    assert both.status_code == 422 and both.json()["error"]["code"] == "body_and_form"
    for bad in ({"a": 1}, {"a": ["x"]}, "grant_type=x"):
        resp = call(client, target="gateway", method="POST", path="/v1/oauth/token", form=bad, **{"as": None})
        assert resp.status_code == 422, bad
    # json.dumps escapes a lone surrogate, which the client's own encoder cannot send
    surrogate = client.post("/api/call", headers={"content-type": "application/json"}, content=json.dumps(
        {"target": "gateway", "method": "POST", "path": "/v1/oauth/token", "form": {"code": "\ud800"}}))
    assert surrogate.status_code == 422 and surrogate.json()["error"]["code"] == "invalid_form"
    assert len(upstream.sent) == 1


def test_call_forwards_patch(dev):
    upstream = Upstream()
    body = {"display_name": None, "preferred_language": "ta-IN"}
    resp = call(console(dev, upstream), target="gateway", method="PATCH", path="/v1/users/me", body=body,
                bearer="abc.def.ghi", **{"as": None})
    assert resp.status_code == 200, resp.text
    [sent] = upstream.sent
    assert (sent.method, str(sent.url)) == ("PATCH", "http://gateway.test/v1/users/me")
    assert json.loads(sent.content) == body and sent.headers["content-type"] == "application/json"
    assert sent.headers["authorization"] == "Bearer abc.def.ghi"


def test_call_signs_a_service_token_as_the_chosen_caller(dev):
    upstream = Upstream()
    resp = call(console(dev, upstream), method="POST", path="/internal/v1/identifiers:lookup",
                body={"type": "email", "value": "a@b.co"}, **{"as": "audit"})
    assert resp.status_code == 200, resp.text
    [sent] = upstream.sent
    assert (sent.method, str(sent.url)) == ("POST", "http://identity.test/internal/v1/identifiers:lookup")
    assert json.loads(sent.content) == {"type": "email", "value": "a@b.co"}
    assert sent.headers["content-type"] == "application/json"
    scheme, token = sent.headers["authorization"].split(" ")
    registry = ServiceKeyRegistry.load(dev.keys_dir / "service-registry.json")
    assert scheme == "Bearer" and ServiceVerifier("identity", registry).verify(token) == "audit"


def test_call_without_as_sends_no_authorization(dev):
    upstream = Upstream()
    assert call(console(dev, upstream), **{"as": None}).status_code == 200
    assert "authorization" not in upstream.sent[0].headers
    assert upstream.sent[0].content == b""


def test_query_string_is_forwarded(dev):
    upstream = Upstream()
    assert call(console(dev, upstream), path="/v1/audit/events?limit=2").status_code == 200
    assert upstream.sent[0].url.query == b"limit=2"


@pytest.mark.parametrize("over, code", [
    ({"target": "nope"}, "unknown_target"),
    ({"target": "http://evil.example"}, "unknown_target"),
    ({"as": "nope"}, "unknown_caller"),
    ({"as": "../identity"}, "unknown_caller"),
    *[({"path": p}, "invalid_path") for p in (
        "http://evil.example/x", "/v1/../internal/v1/x", "/v1/./x", "//evil/x", "/admin", "v1/x",
        "/v1/x\\y", "/v1/\x00", "/v1//x", "/v1/%2e%2e/x", "/v1/a/..#f", "/v1/x\r\ny", "/v1/\ud800",
        "/v1/" + "a" * 70000)],
])
def test_call_rejects_unknown_target_caller_and_bad_paths(dev, over, code):
    upstream = Upstream()
    body = {"target": "identity", "method": "GET", "path": "/v1/x", "body": None,
            "as": "authentication", **over}
    # json.dumps escapes a lone surrogate, which the client's own encoder cannot send
    resp = console(dev, upstream).post("/api/call", content=json.dumps(body),
                                       headers={"content-type": "application/json"})
    assert resp.status_code == 422, resp.text
    assert resp.json()["error"]["code"] == code
    assert upstream.sent == []


def test_service_token_via_gateway_rejected(dev):
    upstream = Upstream()
    client = console(dev, upstream)
    resp = call(client, target="gateway", path="/.well-known/did.json")
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "no_service_token_via_gateway"
    assert upstream.sent == []
    assert call(client, target="gateway", path="/.well-known/did.json", **{"as": None}).status_code == 200
    assert str(upstream.sent[0].url) == "http://gateway.test/.well-known/did.json"


ACCESS_TOKEN = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c3IifQ.c2lnbmF0dXJl-_"


def test_bearer_is_forwarded_only_to_the_gateway(dev):
    upstream = Upstream()
    client = console(dev, upstream)
    resp = call(client, target="gateway", path="/v1/auth/sessions", bearer=ACCESS_TOKEN, **{"as": None})
    assert resp.status_code == 200, resp.text
    [sent] = upstream.sent
    assert str(sent.url) == "http://gateway.test/v1/auth/sessions"
    assert sent.headers["authorization"] == "Bearer " + ACCESS_TOKEN
    refused = call(client, target="identity", path="/v1/identity/me", bearer=ACCESS_TOKEN, **{"as": None})
    assert refused.status_code == 422 and refused.json()["error"]["code"] == "bearer_only_via_gateway"
    assert len(upstream.sent) == 1


def test_bearer_is_refused_with_as_and_must_be_a_token(dev):
    upstream = Upstream()
    client = console(dev, upstream)
    both = call(client, target="gateway", path="/v1/auth/sessions", bearer=ACCESS_TOKEN)  # as authentication
    assert both.status_code == 422 and both.json()["error"]["code"] == "bearer_with_service_token"
    for bad in ("", "a b", "abc\r\nX-Injected: 1", "t\u00e9", "x" * 4097):
        resp = call(client, target="gateway", path="/v1/auth/sessions", bearer=bad, **{"as": None})
        assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_bearer", bad
    assert upstream.sent == []


def test_bearer_is_never_logged_or_echoed(dev, caplog):
    caplog.set_level(logging.DEBUG)

    def unreachable(request):
        raise httpx.ConnectError("nope", request=request)

    answers = [
        call(console(dev), target="gateway", path="/v1/auth/sessions", bearer=ACCESS_TOKEN, **{"as": None}),
        call(console(dev, Upstream(unreachable)), target="gateway", path="/v1/auth/sessions",
             bearer=ACCESS_TOKEN, **{"as": None}),
        call(console(dev), target="identity", path="/v1/identity/me", bearer=ACCESS_TOKEN, **{"as": None}),
        call(console(dev), target="gateway", path="/v1/auth/sessions", bearer=ACCESS_TOKEN),
    ]
    assert [r.status_code for r in answers] == [200, 502, 422, 422]
    for resp in answers:
        assert ACCESS_TOKEN not in resp.text
    assert ACCESS_TOKEN not in caplog.text


def test_caller_without_a_dev_key_is_explained(dev):
    (dev.keys_dir / "services" / "events.key.pem").unlink()
    upstream = Upstream()
    resp = call(console(dev, upstream), **{"as": "events"})
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "missing_dev_key"
    assert upstream.sent == []


def test_call_relays_upstream_status_and_body(dev):
    upstream = Upstream(lambda r: httpx.Response(409, json={"error": {"code": "identifier_taken"}}))
    resp = call(console(dev, upstream))
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == 409 and data["body"] == {"error": {"code": "identifier_taken"}}
    assert isinstance(data["elapsed_ms"], int)


def test_call_relays_a_non_json_reply_as_text(dev):
    upstream = Upstream(lambda r: httpx.Response(500, text="<b>boom</b>"))
    assert call(console(dev, upstream)).json()["body"] == "<b>boom</b>"


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ReadTimeout])
def test_unreachable_upstream_is_502(dev, error):
    def reply(request):
        raise error("nope", request=request)

    resp = call(console(dev, Upstream(reply)))
    assert resp.status_code == 502 and resp.json()["error"]["code"] == "upstream_unreachable"


def test_refuses_a_foreign_host_header_and_a_non_json_post(dev):
    upstream = Upstream()
    client = console(dev, upstream)
    assert client.get("/", headers={"host": "evil.example"}).status_code == 403
    assert client.get("/healthz", headers={"host": "[::1]:3199"}).status_code == 200
    body = json.dumps({"target": "identity", "method": "GET", "path": "/v1/x", "as": "authentication"})
    for headers in ({}, {"content-type": "text/plain"}):
        resp = client.post("/api/call", content=body, headers=headers)
        assert resp.status_code == 415
    assert upstream.sent == []


def test_every_response_refuses_framing_and_external_content(dev, tmp_path, monkeypatch):
    client = console(dev)
    bad_call = {"target": "nope", "method": "GET", "path": "/v1/x"}
    responses = {
        200: [client.get("/"), client.get("/static/app.js"), client.get("/api/version")],
        403: [client.get("/", headers={"host": "evil.example"})],
        404: [client.get("/nowhere"), client.get("/static/nowhere.js")],
        415: [client.post("/api/call", content="{}", headers={"content-type": "text/plain"})],
        422: [client.post("/api/call", json=bad_call), client.post("/api/call", json={})],
    }
    monkeypatch.setattr("aalai_dev_console.main.REPO_ROOT", tmp_path)  # no VERSION file: a 500
    responses[500] = [client.get("/api/version")]
    for status, group in responses.items():
        for resp in group:
            assert resp.status_code == status, resp.text
            assert resp.headers["x-frame-options"] == "DENY", resp.url
            assert resp.headers["content-security-policy"] == (
                "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"), resp.url
            assert resp.headers["x-content-type-options"] == "nosniff"
            assert resp.headers["referrer-policy"] == "no-referrer"


def test_services_health_lists_directory_and_gateway(dev):
    def reply(request):
        if request.url.host == "audit.test":
            raise httpx.ConnectError("down", request=request)
        return httpx.Response(503 if request.url.host == "events.test" else 200)

    upstream = Upstream(reply)
    listed = console(dev, upstream).get("/api/services").json()
    assert [s["name"] for s in listed] == SERVICES
    assert {s["name"]: s["healthy"] for s in listed} == {
        "gateway": True, "identity": True, "authentication": True, "authorization": True,
        "audit": False, "events": False}
    assert listed[0]["url"] == "http://gateway.test"
    assert all(r.url.path == "/healthz" for r in upstream.sent)


def test_services_health_adds_a_gateway_missing_from_the_directory(dev):
    dev.services_file.write_text(json.dumps({"identity": "http://identity.test"}))
    assert [s["name"] for s in console(dev).get("/api/services").json()] == ["identity", "gateway"]


def test_version_reads_the_VERSION_file(dev):
    assert console(dev).get("/api/version").json() == {
        "platform": (REPO_ROOT / "VERSION").read_text().strip(), "console": __version__}


def test_create_and_lookup_identity_through_the_console(pg, dev):
    url = pg.create_database()
    apply_migrations(url, [MIGRATIONS_DIR])
    settings = IdentitySettings(service_name="identity", port=0, env="test", database_url=url,
                                keys_dir=dev.keys_dir, services_file=dev.services_file,
                                id_domain="id.aalai.test", public_base_url="https://id.aalai.test")
    kv = MemoryKV()
    identity = TestClient(build_identity(settings, kv=kv, verifier=TestIssuer().verifier(kv)),
                          raise_server_exceptions=False)

    def forward(request):
        r = identity.request(request.method, request.url.raw_path.decode(), content=request.content,
                             headers=request.headers)
        return httpx.Response(r.status_code, content=r.content, headers=r.headers)

    client = console(dev, httpx.MockTransport(forward))
    created = call(client, method="POST", path="/internal/v1/identities", body={
        "kind": "user", "identifier": {"type": "mobile", "value": "+91 98765 43210"}}).json()
    assert created["status"] == 201, created
    found = call(client, method="POST", path="/internal/v1/identifiers:lookup",
                 body={"type": "mobile", "value": "09876543210"}).json()
    assert found["status"] == 200, found
    assert found["body"]["identity_id"] == created["body"]["id"]
