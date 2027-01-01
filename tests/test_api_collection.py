"""The API reference in documentation/api stays in step with the code, and the Postman collection stays safe to
run on the dev stack: it carries no tokens, keys or people, and it never replaces a service's event routing
unless asked to."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest
from fastapi.routing import APIRoute, iter_route_contexts

from aalai_common.access import route_access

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


SAMPLE = "<a sample made from the schema>"


@pytest.fixture(scope="module")
def marked(generator) -> dict:
    """The collection made with every sample from a schema replaced by SAMPLE: it shows which bodies are samples."""
    real = generator.sample
    generator.sample = lambda schema, comps, depth=0: SAMPLE
    try:
        _, files = generator.render()
    finally:
        generator.sample = real
    return json.loads(files[generator.COLLECTION_FILE])


def items(tree: list, folders: tuple = ()):
    """(folder path, request item) for every request in a collection, in order."""
    for it in tree:
        if "item" in it:
            yield from items(it["item"], folders + (it["name"],))
        else:
            yield folders, it


def skeleton(collection: dict) -> list:
    """Each request's place, name, method and URL."""
    return [(folders, it["name"], it["request"]["method"], it["request"]["url"])
            for folders, it in items(collection["item"])]


def parsed_body(item: dict):
    """A request's raw JSON body, parsed: None if it has none."""
    raw = item["request"].get("body", {}).get("raw")
    return json.loads(raw) if raw else None


def without_samples(collection: dict, marked: dict) -> dict:
    """``collection`` with its raw bodies parsed, and those that ``marked`` shows are samples made from a schema set
    to SAMPLE, whole or inside the dev console's call for an internal route. Samples follow pydantic's schema output,
    which the floor-pinned dependencies may change. Both collections have the same requests in the same order."""
    out = json.loads(json.dumps(collection))
    for (_, it), (_, mark) in zip(items(out["item"]), items(marked["item"]), strict=True):
        parsed, sampled = parsed_body(it), parsed_body(mark)
        if parsed is None:
            continue
        if sampled == SAMPLE:
            parsed = SAMPLE
        elif isinstance(parsed, dict) and isinstance(sampled, dict) and sampled.get("body") == SAMPLE:
            parsed["body"] = SAMPLE
        it["request"]["body"]["raw"] = parsed
    return out


def differences(a, b, where: str = "collection") -> list[str]:
    """Where two JSON values differ, as paths such as ``collection.item['PF-03 User Profile'].item[2].event``."""
    found = []
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            found += differences(a[key], b[key], f"{where}.{key}") if key in a and key in b else [f"{where}.{key}"]
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            label = repr(x["name"]) if isinstance(x, dict) and "name" in x else i
            found += differences(x, y, f"{where}[{label}]")
    elif a != b:
        found.append(where)
    return found


def body(item: dict) -> dict:
    parsed = parsed_body(item)
    return parsed if isinstance(parsed, dict) else {}


def test_the_endpoint_list_matches_the_code(rendered):
    _, files = rendered
    assert (DOCS / "API.md").read_text() == files["API.md"], f"API.md is stale: {FIX}"


def test_the_collection_is_the_one_the_code_makes(rendered, generator, committed, marked):
    """All of it: the info block, the variables and every request, with its scripts, notes and bodies. Only the
    bodies sampled from schemas are left out."""
    _, files = rendered
    fresh = json.loads(files[generator.COLLECTION_FILE])
    assert skeleton(committed) == skeleton(fresh), f"the collection is stale: {FIX}"
    assert skeleton(marked) == skeleton(fresh)
    stale = differences(without_samples(committed, marked), without_samples(fresh, marked))
    assert stale == [], f"the collection is stale at {stale[:3]}: {FIX}"
    assert (DOCS / generator.ENVIRONMENT_FILE).read_text() == files[generator.ENVIRONMENT_FILE], FIX


def test_every_operation_says_what_it_does(rendered):
    cat, _ = rendered
    assert cat.undescribed() == [], "give each route a docstring, or a line in PURPOSE (scripts/build_api_collection.py)"


def enforced_callers(generator) -> tuple[dict, set]:
    """What the services' apps enforce: (METHOD, path) → the services a restricted internal route allows, and which
    of those routes are in the API reference (the others are left out of it, like event delivery)."""
    enforced, listed = {}, set()
    with generator.service_apps() as apps:
        for app in apps.values():
            for context in iter_route_contexts(app.routes):
                route = context.original_route
                if not isinstance(route, APIRoute):
                    continue
                for dependency in route_access(route):
                    if not dependency.services:
                        continue
                    for method in route.methods:
                        enforced[(method, context.path)] = sorted(dependency.services)
                        if route.include_in_schema:
                            listed.add((method, context.path))
    return enforced, listed


def test_every_restricted_internal_route_is_called_as_a_service_it_allows(generator):
    """The collection calls an internal route as a service the route allows, found by reading the route's source
    (``internal_callers``). A declaration the reading misses would be called as a service the route refuses."""
    callers = {key: sorted(allowed) for key, allowed in generator.internal_callers().items()}
    declared = sum(f.read_text().count("services=(") for f in ROOT.glob("services/*/aalai_*/*.py"))
    assert len(callers) == declared, "internal_callers() (scripts/build_api_collection.py) misses a declaration"
    enforced, listed = enforced_callers(generator)  # however a declaration is spelled, and wherever it is
    assert {key: enforced.get(key) for key in callers} == callers
    assert listed <= set(callers), "internal_callers() misses a route in the API reference"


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
