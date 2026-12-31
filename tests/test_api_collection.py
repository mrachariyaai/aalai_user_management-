"""The API reference in documentation/api stays in step with the code, and the Postman collection stays safe to
run on the dev stack: it carries no tokens, keys or people, and it never replaces a service's event routing
unless asked to."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "documentation" / "api"
FIX = "run .venv/bin/python scripts/build_api_collection.py and commit documentation/api"


@pytest.fixture(scope="module")
def generator():
    spec = importlib.util.spec_from_file_location("build_api_collection", ROOT / "scripts" / "build_api_collection.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def rendered(generator):
    """(catalog, {file name: text}) as the code stands now."""
    return generator.render()


@pytest.fixture(scope="module")
def committed() -> dict:
    return json.loads((DOCS / "AALAI-Platform.postman_collection.json").read_text())


def items(tree: list, folders: tuple = ()):
    """(folder path, request item) for every request in a collection, in order."""
    for it in tree:
        if "item" in it:
            yield from items(it["item"], folders + (it["name"],))
        else:
            yield folders, it


def skeleton(collection: dict) -> list:
    """Each request's place, name, method and URL. Sample bodies made from schemas are left out: they follow
    pydantic's schema output, which the floor-pinned dependencies may change."""
    return [(folders, it["name"], it["request"]["method"], it["request"]["url"])
            for folders, it in items(collection["item"])]


def body(item: dict) -> dict:
    raw = item["request"].get("body", {}).get("raw")
    parsed = json.loads(raw) if raw else None
    return parsed if isinstance(parsed, dict) else {}


def test_the_endpoint_list_matches_the_code(rendered):
    _, files = rendered
    assert (DOCS / "API.md").read_text() == files["API.md"], f"API.md is stale: {FIX}"


def test_the_collection_has_a_request_for_what_the_code_serves(rendered, generator, committed):
    _, files = rendered
    fresh = json.loads(files[generator.COLLECTION_FILE])
    assert skeleton(committed) == skeleton(fresh), f"the collection is stale: {FIX}"
    assert (DOCS / generator.ENVIRONMENT_FILE).read_text() == files[generator.ENVIRONMENT_FILE], FIX


def test_every_operation_says_what_it_does(rendered):
    cat, _ = rendered
    assert cat.undescribed() == [], "give each route a docstring, or a line in PURPOSE (scripts/build_api_collection.py)"


def test_every_built_service_has_a_folder(generator):
    built = {p.parent.parent.name for p in ROOT.glob("services/*/aalai_*/main.py")}
    assert built <= set(generator.SERVICES), "add each service, its dev port and its folder title to SERVICES"


def test_the_subscription_change_runs_only_when_asked_and_sends_the_real_list(committed):
    # A sample list sent here once replaced user-profile's subscription, and it stopped hearing user.registered.
    source = (ROOT / "services" / "user-profile" / "aalai_user_profile" / "main.py").read_text()
    registered = re.findall(r'"([^"]+)"', re.search(r"subscriptions=\[([^\]]*)\]", source).group(1))
    found = [it for _, it in items(committed["item"])
             if str(body(it).get("path", "")).startswith("/internal/v1/subscriptions/")]
    assert len(found) == 1
    sent = body(found[0])
    assert (sent["method"], sent["path"], sent["as"]) == ("PUT", "/internal/v1/subscriptions/{{subscriber}}",
                                                          "user-profile")
    assert sent["body"] == {"event_types": registered}
    pre = [line for event in found[0].get("event", []) if event["listen"] == "prerequest"
           for line in event["script"]["exec"]]
    assert 'if (pm.variables.get("allow_subscription_change") !== "yes") pm.execution.skipRequest();' in pre
    variables = {v["key"]: v["value"] for v in committed["variable"]}
    assert (variables["allow_subscription_change"], variables["subscriber"]) == ("no", "user-profile")


def test_the_collection_carries_no_tokens_keys_or_people(committed):
    variables = {v["key"]: v["value"] for v in committed["variable"]}
    assert {k for k, v in variables.items() if v} == {"gateway", "console", "redirect_uri", "subscriber",
                                                       "allow_subscription_change"}
    text = (DOCS / "AALAI-Platform.postman_collection.json").read_text()
    assert "eyJ" not in text  # no JWT or JWS
    assert "-----BEGIN" not in text  # no PEM key
    assert not re.search(r"\+91\d{10}", text)  # no mobile number: a run makes a random one
    emails = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)
    assert all(e.endswith("@example.test") for e in emails), emails
