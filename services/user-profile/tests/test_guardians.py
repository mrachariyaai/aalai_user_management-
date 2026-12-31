"""Who may add a minor: the GuardianVerifier. Phase 1's is an adult's self-declaration and a verified mobile, and it
never runs in prod. The evidence is checked, never stored."""
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from aalai_common.ids import new_id
from aalai_user_profile.guardians import GuardianVerification, SelfDeclarationVerifier
from aalai_user_profile.main import build_app

URL = "/v1/users/me/dependents"
EVIDENCE = {"method": "self_declaration", "adult": True, "guardian": True}
MISSING = object()


def _rows(env, sql, **params):
    with env["db"].transaction() as conn:
        return conn.execute(text(sql), params).all()


def _add(client, auth, evidence=EVIDENCE):
    body = {"display_name": "Anu Raman"}
    if evidence is not MISSING:
        body["guardian_evidence"] = evidence
    return client.post(URL, json=body, headers=auth)


def _refused(resp, status, code, details=None):
    assert resp.status_code == status and resp.json()["error"]["code"] == code, resp.text
    if details is not None:
        assert resp.json()["error"]["details"] == details


def _nothing_minted_or_written(env):
    assert env["identity"].created == []
    assert _rows(env, "select 1 from users") == [] and _rows(env, "select 1 from dependents") == []
    assert {r.type for r in _rows(env, "select type from event_outbox")} <= {"audit.recorded"}


def _app(env, settings=None, **kwargs):
    """Another app on the test's database and fake identity, built with ``kwargs``."""
    kv = env["kv"]
    return build_app(settings or env["settings"], kv=kv, verifier=env["issuer"].verifier(kv),
                     identity=env["identity"], **kwargs)


def test_guardian_needs_a_verified_mobile(env):
    holder = env["identity"].add_person(verified=("email",))
    auth = env["user_auth"](holder)
    _refused(_add(env["client"], auth), 403, "guardian_not_verified", {"reason": "mobile_not_verified"})
    _nothing_minted_or_written(env)
    env["identity"].identities[holder]["verified"] = ["email", "mobile"]  # they verify a mobile number
    assert _add(env["client"], auth).status_code == 201


@pytest.mark.parametrize("evidence", [
    MISSING, None, {}, {**EVIDENCE, "adult": False}, {**EVIDENCE, "guardian": False},
    {**EVIDENCE, "dob": "2015-04-01"}, {**EVIDENCE, "method": "digilocker"},
    {"method": "self_declaration", "adult": True}, {**EVIDENCE, "adult": 1}, {**EVIDENCE, "guardian": "true"},
    {**EVIDENCE, "method": ["self_declaration"]}, {**EVIDENCE, "method": "Self_Declaration"},
], ids=["missing", "null", "empty", "not_adult", "not_guardian", "extra_key", "digilocker", "no_guardian_key",
        "adult_is_1", "guardian_is_text", "method_is_a_list", "method_case"])
def test_guardian_evidence_must_be_the_self_declaration(env, evidence):
    holder = env["identity"].add_person()
    resp = _add(env["client"], env["user_auth"](holder), evidence)
    _refused(resp, 422, "invalid_guardian_evidence")
    assert "2015" not in resp.text and "digilocker" not in resp.text  # the evidence is never quoted back
    assert env["identity"].calls == []  # refused before identity is asked
    _nothing_minted_or_written(env)


def test_self_declaration_is_refused_in_prod(env):
    app = _app(env, settings=env["settings"].model_copy(update={"env": "prod"}))
    try:
        assert isinstance(app.state.guardian_verifier, SelfDeclarationVerifier)  # prod's default too
        holder = env["identity"].add_person()
        client = TestClient(app, raise_server_exceptions=False)
        for evidence in (EVIDENCE, {}):  # refused before the evidence is read
            _refused(_add(client, env["user_auth"](holder), evidence), 503, "guardian_verification_unavailable")
        assert env["identity"].calls == []  # the fake was never called
        _nothing_minted_or_written(env)
    finally:
        app.state.db.dispose()


@pytest.mark.parametrize("status", ["suspended", "deletion_requested", "deleted"])
def test_inactive_guardian_refused(env, status):
    for verified in (("email", "mobile"), ()):  # the status is checked before the mobile
        holder = env["identity"].add_person(verified=verified, status=status)
        resp = _add(env["client"], env["user_auth"](holder))
        _refused(resp, 403, "guardian_not_verified", {"reason": "identity_inactive"})
    _nothing_minted_or_written(env)


def test_unknown_guardian_refused(env):
    """Someone identity does not know (a token outliving its identity) is no guardian."""
    resp = _add(env["client"], env["user_auth"](new_id("usr")))
    _refused(resp, 403, "guardian_not_verified", {"reason": "identity_inactive"})
    _nothing_minted_or_written(env)


def test_self_declaration_verifier_records_its_method_and_the_clock(env):
    holder = env["identity"].add_person()
    verifier = SelfDeclarationVerifier(env["identity"], lambda: 1_800_000_000.5, "test")
    assert verifier.verify(holder, dict(EVIDENCE)) == GuardianVerification(
        "self_declaration+verified_mobile", datetime.fromtimestamp(1_800_000_000.5, timezone.utc))
    assert SelfDeclarationVerifier.METHOD == "self_declaration+verified_mobile"


def test_another_guardian_verifier_plugs_into_the_seam(env):
    """A DigiLocker-style verifier takes its own evidence through the same route."""

    class DocumentVerifier:
        def __init__(self):
            self.seen = []

        def verify(self, holder_id: str, evidence: dict) -> GuardianVerification:
            self.seen.append((holder_id, evidence))
            return GuardianVerification("document_check", datetime(2027, 1, 1, tzinfo=timezone.utc))

    verifier = DocumentVerifier()
    app = _app(env, guardian_verifier=verifier)
    try:
        holder = env["identity"].add_person(verified=())  # this verifier needs no mobile
        evidence = {"method": "document_check", "reference": "ref-2f7d91c4"}
        resp = _add(TestClient(app, raise_server_exceptions=False), env["user_auth"](holder), evidence)
        assert resp.status_code == 201, resp.text
        assert resp.json()["verification"]["method"] == "document_check"
        assert verifier.seen == [(holder, evidence)]
        assert _rows(env, "select verification_method from dependents") == [("document_check",)]
        assert "ref-2f7d91c4" not in str(_rows(env, "select * from dependents"))  # evidence is never stored
        assert "ref-2f7d91c4" not in str(_rows(env, "select data from event_outbox"))
    finally:
        app.state.db.dispose()
