"""The "What's built" page: FEATURES.md as data, and the script that runs the live checks."""
from __future__ import annotations

import json
import re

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


def test_checks_stay_out_of_the_history_panel():
    """The run's replies hold tokens and recovery codes: ``quiet`` calls are neither shown nor remembered."""
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    script = (STATIC / "status.js").read_text(encoding="utf-8")
    assert "if (request.quiet)" in app
    assert app.index("if (request.quiet)") < app.index("callHistory.unshift(entry)")
    assert "quiet: true" in script and "fetch(\"/api/call\"" not in script


def test_status_js_says_which_down_services_are_not_built_yet():
    """The service directory also lists planned services: their failures must not read as breakage."""
    script = (STATIC / "status.js").read_text(encoding="utf-8")
    for used in ("built.planned.has(service.name)", '"not_built_yet"', "not built yet"):
        assert used in script, used
