"""One display-name rule wherever a name is taken: a person's own account, a dependent's add and a dependent's edit.
A refused name is stored nowhere, and the refusal never quotes it."""
import json

import pytest

from aalai_common.errors import ValidationFailed
from aalai_user_profile import rules

URL = "/v1/users/me/dependents"
EVIDENCE = {"method": "self_declaration", "adult": True, "guardian": True}
ROUTES = ["account", "dependent_add", "dependent_edit"]
UNCHANGED = {"account": None, "dependent_add": [], "dependent_edit": ["Anu Raman"]}  # what each reads after a refusal
FILLERS = ["\u3164", "\u115f", "\u1160", "\uffa0"]  # Hangul fillers: letters (Lo) that show nothing
PRIVATE_USE = ["\ue000", "\uf8ff", "\U000f0000", "\U0010fffd"]  # Co, in the BMP and planes 15 and 16
NONCHARACTERS = ([chr(point) for point in range(0xFDD0, 0xFDF0)]
                 + [chr(plane << 16 | low) for plane in range(17) for low in (0xFFFE, 0xFFFF)])


def _send(env, route, name):
    """Send ``name`` as a display name by ``route``: the answer, and a function reading the display name stored. The
    body is sent as JSON text, so that a lone surrogate arrives escaped (``"a\\ud800"``), as JSON allows."""
    holder = env["identity"].add_person()  # with a verified mobile, so they may add a minor
    auth = {**env["user_auth"](holder), "Content-Type": "application/json"}
    client = env["client"]

    def read(path):
        resp = client.get(path, headers=auth)
        assert resp.status_code == 200, resp.text
        return resp.json()

    def names():
        return [d["dependent"]["display_name"] for d in read(URL)["dependents"]]

    if route == "account":
        resp = client.patch("/v1/users/me", content=json.dumps({"display_name": name}), headers=auth)
        return resp, lambda: read("/v1/users/me")["display_name"]
    if route == "dependent_add":
        body = {"display_name": name, "guardian_evidence": EVIDENCE}
        return client.post(URL, content=json.dumps(body), headers=auth), names
    added = client.post(URL, json={"display_name": "Anu Raman", "guardian_evidence": EVIDENCE}, headers=auth)
    assert added.status_code == 201, added.text
    resp = client.patch(f"{URL}/{added.json()['link_id']}", content=json.dumps({"display_name": name}), headers=auth)
    return resp, names


def _assert_refused(env, route, name):
    resp, stored = _send(env, route, name)
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "invalid_display_name", (repr(name), resp.text)
    assert stored() == UNCHANGED[route], repr(name)
    assert "Priya" not in resp.text


@pytest.mark.parametrize("route", ROUTES)
def test_hangul_fillers_are_refused(env, route):
    for filler in FILLERS:
        for name in (filler, filler * 3, f"Priya{filler}Raman"):
            _assert_refused(env, route, name)


@pytest.mark.parametrize("route", ROUTES)
def test_private_use_characters_are_refused(env, route):
    for character in PRIVATE_USE:
        for name in (character, f"Priya{character}Raman"):
            _assert_refused(env, route, name)


@pytest.mark.parametrize("route", ROUTES)
def test_noncharacters_are_refused(env, route):
    assert len(NONCHARACTERS) == 66  # U+FDD0 to U+FDEF, and U+xFFFE and U+xFFFF in each of the 17 planes
    for character in NONCHARACTERS:
        with pytest.raises(ValidationFailed):
            rules.display_name(f"Priya{character}Raman")
    for character in ("\ufdd0", "\ufdef", "\ufffe", "\uffff", "\U0001fffe", "\U0010ffff"):
        for name in (character, f"Priya{character}Raman"):
            _assert_refused(env, route, name)


@pytest.mark.parametrize("route", ROUTES)
def test_lone_surrogates_are_refused_never_a_500(env, route):
    for name in ("a\ud800", "\udfff", "Priya\udc00Raman"):
        _assert_refused(env, route, name)


@pytest.mark.parametrize("route", ROUTES)
def test_characters_newer_than_python_knows_are_kept(env, route):
    """Python 3.10 knows Unicode 13, so a newer emoji (U+1FAE0, Unicode 14) reads as unassigned (Cn): not refused."""
    name = "Priya \U0001fae0"
    resp, stored = _send(env, route, name)
    assert resp.status_code in (200, 201), resp.text
    assert stored() == (name if route == "account" else [name])
