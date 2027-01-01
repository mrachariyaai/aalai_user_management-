"""The "What's built" page: FEATURES.md as data, and the script that runs the live checks."""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient

from aalai_authentication import __version__ as authentication_version
from aalai_common.config import REPO_ROOT
from aalai_dev_console import __version__ as console_version
from aalai_dev_console.main import build_app
from aalai_dev_console.settings import DevConsoleSettings
from aalai_identity import __version__ as identity_version

STATIC = REPO_ROOT / "tools" / "dev-console" / "aalai_dev_console" / "static"

SAMPLE = """\
# AALAI Platform: Feature List

Platform version: **1.2.0** (history in [CHANGELOG.md](CHANGELOG.md))

## Versioning

- Not a feature.

## Components

| Component | Feature | Version | Status | Since |
| --- | --- | --- | --- | --- |
| `aalai-one` | The first thing | 0.3.0 | Active | 0.1.0 |
| `aalai-two` | The second thing | 0.2.0 | Core done | 0.1.0 |

Planned components:

| Component | Feature | Plan |
| --- | --- | --- |
| consent | Consent manager | Plan 6 |

## Features

The tag in brackets is the version that added the feature.

### The first thing (`aalai-one`)

- `[0.1.0 · 1.0.0]` Signs `people` in:
  - by <b>email</b>;
- Planned in Plan 3:
  - something later.
"""


def console(tmp_path, features_file) -> TestClient:
    services = tmp_path / "services.json"
    services.write_text(json.dumps({"gateway": "http://gateway.test"}))
    settings = DevConsoleSettings(env="test", keys_dir=tmp_path, services_file=services,
                                  features_file=features_file)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={}))
    return TestClient(build_app(settings, transport=transport), base_url="http://127.0.0.1:3199",
                      raise_server_exceptions=False)


def test_features_endpoint_parses_components_and_entries(tmp_path):
    sample = tmp_path / "FEATURES.md"
    sample.write_text(SAMPLE, encoding="utf-8")
    reply = console(tmp_path, sample).get("/api/features")
    assert reply.status_code == 200
    assert reply.json() == {
        "platform": "1.2.0",
        "components": [
            {"name": "aalai-one", "feature": "The first thing", "version": "0.3.0", "status": "Active"},
            {"name": "aalai-two", "feature": "The second thing", "version": "0.2.0", "status": "Core done"},
        ],
        "planned": [{"name": "consent", "feature": "Consent manager", "plan": "Plan 6"}],
        "sections": [{"title": "The first thing (aalai-one)", "entries": [
            {"component_version": "0.1.0", "platform_version": "1.0.0", "text": "Signs people in:",
             "planned": False,
             "children": [{"text": "by <b>email</b>;", "planned": False, "children": []}]},
            {"component_version": None, "platform_version": None, "text": "Planned in Plan 3:",
             "planned": True,
             "children": [{"text": "something later.", "planned": True, "children": []}]},
        ]}],
    }


def test_features_endpoint_reads_the_real_file(tmp_path):
    reply = console(tmp_path, DevConsoleSettings(env="test").features_file).get("/api/features")
    assert reply.status_code == 200
    versions = {row["name"]: row["version"] for row in reply.json()["components"]}
    assert versions["aalai-authentication"] == authentication_version
    assert versions["aalai-identity"] == identity_version
    assert versions["aalai-dev-console"] == console_version
    assert reply.json()["sections"] and reply.json()["planned"]


def test_features_missing_file_is_503(tmp_path):
    reply = console(tmp_path, tmp_path / "nowhere.md").get("/api/features")
    assert reply.status_code == 503
    assert reply.json()["error"]["code"] == "features_unavailable"


def test_whats_built_is_the_first_section_and_loads_status_js(tmp_path):
    client = console(tmp_path, tmp_path / "nowhere.md")
    page = client.get("/").text
    assert re.search(r"<section[^>]*>", page).group(0) == '<section data-title="What\'s built">'
    assert page.index('<script src="/static/app.js"></script>') < page.index('<script src="/static/status.js"></script>')
    script = client.get("/static/status.js")
    assert script.status_code == 200 and "javascript" in script.headers["content-type"]


def test_status_js_uses_only_example_test_addresses_and_textcontent():
    script = (STATIC / "status.js").read_text(encoding="utf-8")
    assert "@example.test" in script
    assert set(re.findall(r"@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", script)) == {"example.test"}
    assert "innerHTML" not in script and "textContent" in script


def test_whats_built_checks_the_user_profile():
    script = (STATIC / "status.js").read_text(encoding="utf-8")
    signed_in = script[script.index("async function checkSignedIn"):script.index("async function runChecks")]
    sign_out = signed_in.index('needsSession("Sign out')
    for name in ("My account data (GET /v1/users/me)",
                 "Update my preferences (PATCH /v1/users/me/preferences)"):
        assert signed_in.index(f'needsSession("{name}"') < sign_out, name


def test_whats_built_checks_a_delegation_invite():
    script = (STATIC / "status.js").read_text(encoding="utf-8")
    signed_in = script[script.index("async function checkSignedIn"):script.index("async function runChecks")]
    start = signed_in.index('needsSession("Invite a family delegate, then cancel the invite"')
    assert start < signed_in.index('needsSession("Sign out')  # while the token still works
    invite = signed_in[start:signed_in.index("await needsSession(", start)]
    assert 'signedCall(accessToken, "POST", "/v1/users/me/delegations", {})' in invite
    assert "`/v1/users/me/delegations/${encodeURIComponent(invited.body.invite_id)}`" in invite
    assert 'signedCall(accessToken, "DELETE", invite)' in invite
    assert "invited.status !== 201" in invite and "cancelled.status === 204" in invite
    assert "invite_code" not in script  # the run never reads the code, so it can show it nowhere
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    try_list = page[page.index("<h2>Try these yourself</h2>"):]
    assert "<li>Dependents and family delegates: the Dependents tab.</li>" in try_list[:try_list.index("</ul>")]


def test_checks_stay_out_of_the_history_panel():
    """The run's replies hold tokens and recovery codes: ``quiet`` calls are neither shown nor remembered."""
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    script = (STATIC / "status.js").read_text(encoding="utf-8")
    assert "if (request.quiet)" in app
    assert app.index("if (request.quiet)") < app.index("callHistory.unshift(entry)")
    assert "quiet: true" in script and "fetch(\"/api/call\"" not in script


# Runs the page's own scripts in Node, with a stand-in DOM and canned console answers, then presses "Run all
# checks": the identity and authorization services are down, user-profile is planned, and the code limit is hit.
PAGE = r"""
const vm = require("vm"), fs = require("fs");
class Element_ {
  constructor() { this.children = []; this.own = ""; this.className = ""; this.value = ""; this.dataset = {};
    this.classList = { toggle() {} };
    this.elements = new Proxy({}, { get: (seen, name) => (seen[name] ||= new Element_()) }); }
  set textContent(value) { this.own = String(value); this.children = []; }
  get textContent() { return this.own + this.children.map((child) => child.textContent).join(""); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.own = ""; this.children = nodes; }
  addEventListener() {}
}
const answers = {
  "/api/version": { platform: "1.0.0" },
  "/api/features": { components: [], sections: [], planned: [{ name: "user-profile" }] },
  "/api/services": [{ name: "gateway", healthy: true }, { name: "user-profile", healthy: false },
                    { name: "identity", healthy: false }],
};
const refused = { status: 429, body: { error: { code: "rate_limited" } }, elapsed_ms: 1 };
const fetch = async (url) => ({ ok: true, status: 200, json: async () => (url === "/api/call" ? refused : answers[url]) });
const ids = {};
const context = vm.createContext({ fetch, performance, crypto: globalThis.crypto, location: {}, window: {},
  navigator: {}, FormData: class {}, Option: Element_,
  document: { getElementById: (id) => (ids[id] ||= new Element_()), createElement: () => new Element_(),
              querySelectorAll: () => [] } });
for (const name of ["app.js", "status.js"]) vm.runInContext(fs.readFileSync(process.argv[1] + "/" + name, "utf8"), context);
// Pressed at once, before the feature list has arrived.
vm.runInContext("runChecks()", context).then(() => console.log(JSON.stringify({
  rows: ids["check-results"].children.slice(1).map((row) => [row.className, ...row.children.map((c) => c.textContent)]),
  summary: ids["built-summary"].textContent,
})));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node runs the page's scripts")
def test_a_run_shows_planned_services_as_planned_and_explains_the_code_limit():
    done = subprocess.run(["node", "-e", PAGE, str(STATIC)], capture_output=True, text=True, timeout=30, check=True)
    page = json.loads(done.stdout)
    rows = {row[2]: row for row in page["rows"]}

    state, mark, _, _, _, note = rows["Service user-profile is up"]
    assert state == "skipped" and mark != "❌" and note == "planned"
    assert rows["Service gateway is up"][0] == "pass"
    assert rows["Service identity is up"][0] == "fail"  # not planned, so it must be up

    sign_in = rows["Sign in by one-time code (new test person)"]
    assert sign_in[0] == "fail" and sign_in[-1] == (
        "rate_limited: Too many one-time codes from this address. Wait a few minutes and run again.")
    counted = [row for row in page["rows"] if row[-1] != "planned"]
    passed = sum(row[0] == "pass" for row in counted)
    assert f"{passed} of {len(counted)} passed on the last run" in page["summary"]
    assert "not built" not in page["summary"]


# The same page, its Services tab checked: user-profile is not built yet (FEATURES.md plans it), identity is down.
HEALTH = PAGE[:PAGE.index("// Pressed at once")].replace(
    '[{ name: "user-profile" }]', '[{ name: "user-profile", feature: "PF-03 User Profile", plan: "Plan 4" }]') + r"""
vm.runInContext("checkHealth()", context).then(() => console.log(JSON.stringify(
  ids["health"].children.map((row) => [row.children[0].textContent, row.children[2].className,
                                       row.children[2].textContent]))));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node runs the page's scripts")
def test_services_tab_shows_a_service_not_built_yet_with_its_plan():
    done = subprocess.run(["node", "-e", HEALTH, str(STATIC)], capture_output=True, text=True, timeout=30, check=True)
    assert json.loads(done.stdout) == [["gateway", "up", "up"],
                                       ["user-profile", "planned", "not built yet (Plan 4)"],
                                       ["identity", "down", "down"]]  # built, so down means down
    health = (STATIC / "app.js").read_text(encoding="utf-8")
    health = health[health.index("async function checkHealth"):health.index("const tabs = ")]
    assert "innerHTML" not in health  # the plan is FEATURES.md text: shown as text


# The same page, with a console that answers as the services do: the run signs a new test person in, reads and edits
# their account, then invites a family delegate and cancels the invite. Every call the run sends is recorded, and the
# invite's code must show nowhere.
SECRET_CODE = "Delegation-Code-Never-Shown-0123456789abcd"
INVITE_ID = "dli_01JQZXV9W4B6K8M2N5P7R3T0YC"
ACCOUNT_REPLY = '"GET /v1/users/me": [200, { aalai_id: "usr_1" }],'
PREFERENCES_REPLY = '"PATCH /v1/users/me/preferences": [200, { preferences: { notification_opt_outs: ["marketing"] } }],'
DELEGATION_RUN = PAGE[:PAGE.index("const refused")] + r"""
const sent = [];
const replies = {
  "POST /v1/auth/otp/send": [202, { otp_id: "otp_1" }],
  "POST /v1/auth/dev/inbox": [200, { codes: [{ code: "123456" }] }],
  "POST /v1/auth/otp/verify": [200, { status: "registration_required", registration_token: "registration" }],
  "POST /v1/users/register": [201, { access_token: "access.token.signed", refresh_token: "refresh",
                                      session_id: "ses_1", aalai_id: "usr_1" }],
  "POST /v1/users/me/delegations": [201, { invite_id: "INVITE_ID", invite_code: "SECRET_CODE",
                                           expires_at: "2027-01-04T00:00:00+00:00" }],
  "DELETE /v1/users/me/delegations/INVITE_ID": [204, ""],
  ACCOUNT_REPLY
  PREFERENCES_REPLY
};
const fetch = async (url, options) => {
  if (url !== "/api/call") return { ok: true, status: 200, json: async () => answers[url] };
  const call = JSON.parse(options.body);
  sent.push(call);
  const [status, body] = replies[`${call.method} ${call.path}`] || [200, {}];
  return { ok: true, status: 200, json: async () => ({ status, body, elapsed_ms: 1 }) };
};
""".replace("INVITE_ID", INVITE_ID).replace("SECRET_CODE", SECRET_CODE).replace(
    "ACCOUNT_REPLY", ACCOUNT_REPLY).replace("PREFERENCES_REPLY", PREFERENCES_REPLY) + PAGE[
    PAGE.index("const ids = {};"):PAGE.index("// Pressed at once")] + r"""
vm.runInContext("runChecks()", context).then(() => console.log(JSON.stringify({
  rows: ids["check-results"].children.slice(1).map((row) => [row.className, ...row.children.map((c) => c.textContent)]),
  shown: Object.fromEntries(Object.entries(ids).map(([id, node]) => [id, node.textContent])),
  sent,
})));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node runs the page's scripts")
def test_a_run_invites_a_family_delegate_and_cancels_without_showing_the_code():
    done = subprocess.run(["node", "-e", DELEGATION_RUN, str(STATIC)], capture_output=True, text=True, timeout=30,
                          check=True)
    page = json.loads(done.stdout)
    rows = {row[2]: row for row in page["rows"]}
    state, _, _, status, _, _ = rows["Invite a family delegate, then cancel the invite"]
    assert (state, status) == ("pass", "204"), rows
    invite, cancel = [call for call in page["sent"] if call["path"].startswith("/v1/users/me/delegations")]
    assert (invite["method"], invite["body"], invite["bearer"]) == ("POST", {}, "access.token.signed")
    assert (cancel["method"], cancel["path"], cancel["body"]) == ("DELETE", f"/v1/users/me/delegations/{INVITE_ID}",
                                                                  None)
    assert SECRET_CODE not in done.stdout  # in no row, note or element of the page, and in no call sent after it


USER_PROFILE_ROWS = ("My account data (GET /v1/users/me)", "Update my preferences (PATCH /v1/users/me/preferences)")
ERROR = '[500, { error: { code: "internal_error", message: "Internal error" } }],'


@pytest.mark.skipif(shutil.which("node") is None, reason="Node runs the page's scripts")
@pytest.mark.parametrize("account, preferences, state, note", [
    (ACCOUNT_REPLY, PREFERENCES_REPLY, "pass", ""),
    ('"GET /v1/users/me": ' + ERROR, '"PATCH /v1/users/me/preferences": ' + ERROR, "fail", "internal_error"),
    ('"GET /v1/users/me": [200, { aalai_id: "usr_2" }],',  # someone else's account, and the edit not kept
     '"PATCH /v1/users/me/preferences": [200, { preferences: { notification_opt_outs: [] } }],', "fail",
     "unexpected_response"),
], ids=["answered", "500", "wrong_body"])
def test_a_run_checks_the_persons_account_and_preferences(account, preferences, state, note):
    run = DELEGATION_RUN.replace(ACCOUNT_REPLY, account).replace(PREFERENCES_REPLY, preferences)
    done = subprocess.run(["node", "-e", run, str(STATIC)], capture_output=True, text=True, timeout=30, check=True)
    page = json.loads(done.stdout)
    rows = {row[2]: row for row in page["rows"]}
    for name in USER_PROFILE_ROWS:
        row_state, _, _, _, _, row_note = rows[name]
        assert (row_state, row_note) == (state, note), rows[name]
    assert [(call["method"], call["path"]) for call in page["sent"] if call["path"].startswith("/v1/users/me")][:2] == [
        ("GET", "/v1/users/me"), ("PATCH", "/v1/users/me/preferences")]
