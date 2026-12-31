"""Cross-service: user-profile, used as a client would use it, through the gateway.

Registration makes the person's account through identity's ``user.registered``, and the person edits it. A guardian
adds a minor, whom identity mints. An adult chooses a family delegate, then ends the link. Account data never
reaches a database, an event, an audit record or a log in clear.
"""
import json
import secrets
import time

import httpx
import pytest
from sqlalchemy import text

from aalai_common.ids import new_ulid

pytestmark = pytest.mark.e2e

ME, PREFERENCES = "/v1/users/me", "/v1/users/me/preferences"
DEPENDENTS, DELEGATIONS = "/v1/users/me/dependents", "/v1/users/me/delegations"
DEFAULT_PREFERENCES = {"channels": ["in_app", "email", "sms"], "quiet_hours": None, "notification_opt_outs": []}
QUIET_HOURS = {"start": "22:00", "end": "07:00", "timezone": "Asia/Kolkata"}
EVIDENCE = {"method": "self_declaration", "adult": True, "guardian": True}


@pytest.fixture
def gateway(platform):
    with httpx.Client(base_url=platform.url("gateway"), timeout=10) as client:
        yield client


def _poll(fn, timeout_s=10.0, interval_s=0.2):
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if result or time.monotonic() > deadline:
            return result
        time.sleep(interval_s)


def _at_least(count: int, fn, timeout_s: float = 10.0) -> list:
    """``fn()`` once it returns ``count`` rows, or what it returns when the time is up: events and audit records
    arrive through the events service, a moment after the request that made them."""
    rows: list = []

    def enough() -> bool:
        nonlocal rows
        rows = fn()
        return len(rows) >= count

    _poll(enough, timeout_s)
    return rows


def _ok(resp, status=200):
    assert resp.status_code == status, f"{resp.request.method} {resp.request.url}: {resp.status_code} {resp.text}"
    return resp.json() if resp.content else None


def _email() -> str:
    return f"e2e-{new_ulid().lower()}@example.test"


def _mobile() -> str:
    return f"+9198{secrets.randbelow(10 ** 8):08d}"


def _register(gateway, channel: str, destination: str) -> dict:
    """A new person: a one-time code to a synthetic email or mobile, read from the dev inbox, then registration."""
    otp_id = _ok(gateway.post("/v1/auth/otp/send", json={
        "channel": channel, "destination": destination, "purpose": "signin"}), 202)["otp_id"]
    code = _ok(gateway.post("/v1/auth/dev/inbox", json={"destination": destination}))["codes"][0]["code"]
    verified = _ok(gateway.post("/v1/auth/otp/verify", json={"otp_id": otp_id, "code": code}))
    registered = _ok(gateway.post("/v1/users/register", json={
        "registration_token": verified["registration_token"], "accept_terms": True}), 201)
    return {**registered, "auth": {"Authorization": "Bearer " + registered["access_token"]}}


def _rows(platform, database: str, sql: str, **params) -> list[dict]:
    with platform.db(database).transaction() as c:
        return [dict(r) for r in c.execute(text(sql), params).mappings()]


def _events(platform, type: str, **data) -> list[dict]:
    """``{"source", "data"}`` of each ``type`` event in the events log whose data holds ``data``, oldest first."""
    return _rows(platform, "events", "select source, data from events where type = :t"
                 " and data @> cast(:d as jsonb) order by seq", t=type, d=json.dumps(data))


def _account_created_at(platform, identity_id: str):
    """When user-profile made the person's account row; None while it has none."""
    rows = _rows(platform, "user-profile", "select created_at from users where id = :id", id=identity_id)
    return rows[0]["created_at"] if rows else None


def _accounts_made_by_user_registered(platform, since) -> list[dict]:
    """The audit records of the accounts that the ``user.registered`` handler made from ``since`` on.

    Such a record names no person (P12), yet it can be told apart. The events service delivers to user-profile one
    event at a time, and the handler makes the row and its record in one transaction, which starts at the row's
    ``created_at``. Every earlier delivery's record is older than that. So from an account's ``created_at`` on, the
    first record is that account's, and it is the only one until the handler makes another account.
    """
    return _rows(platform, "audit", "select * from audit_events where action = 'user_profile.account.created'"
                 " and details->>'trigger' = 'user.registered' and occurred_at >= :since order by seq", since=since)


def _profile_records_by(platform, identity_id: str) -> list[dict]:
    """The user-profile audit records the person is the actor of. Their AALAI ID is kept in the side table."""
    return _rows(platform, "audit", "select e.* from audit_events e join audit_personal p using (seq)"
                 " where p.actor_id = :id and e.source_service = 'user-profile' order by e.seq", id=identity_id)


def _columns_holding(platform, database: str, value: str) -> list[str]:
    """``table.column`` of each text, varchar or jsonb column in ``database`` that holds ``value`` in clear."""
    with platform.db(database).transaction() as c:
        columns = c.execute(text(
            "select table_schema, table_name, column_name from information_schema.columns"
            " where data_type in ('text', 'jsonb', 'character varying')"
            " and table_schema not in ('pg_catalog', 'information_schema')")).all()
        return [f"{table}.{column}" for schema, table, column in columns
                if c.execute(text(f'select 1 from "{schema}"."{table}" where strpos("{column}"::text, :v) > 0'
                                  " limit 1"), {"v": value}).first()]


def test_registration_creates_the_account_and_it_is_editable_through_the_gateway(platform, gateway):
    person = _register(gateway, "email", _email())
    x, auth = person["aalai_id"], person["auth"]

    # identity's user.registered makes the account before the person has called user-profile at all.
    created_at = _poll(lambda: _account_created_at(platform, x))
    assert created_at, f"no account row for the new person:\n{platform.log_tail('user-profile')}"
    made = _poll(lambda: _accounts_made_by_user_registered(platform, created_at))
    assert len(made) == 1, f"{made}\n{platform.log_tail('user-profile')}"
    [record] = made
    assert (record["source_service"], record["actor_type"], record["result"], record["details"]) == (
        "user-profile", "service", "success", {"trigger": "user.registered"})
    assert (record["resource_id"], record["subject_pseudonym"]) == (None, None) and x not in str(record)

    me = _ok(gateway.get(ME, headers=auth))
    assert (me["aalai_id"], me["display_name"], me["preferred_language"]) == (x, None, "en")
    assert (me["preferences"], me["sections"]) == (DEFAULT_PREFERENCES, [])

    edited = _ok(gateway.patch(ME, headers=auth, json={"display_name": "Priya Raman", "preferred_language": "ta-IN"}))
    assert (edited["display_name"], edited["preferred_language"]) == ("Priya Raman", "ta-IN")
    preferences = {**DEFAULT_PREFERENCES, "quiet_hours": QUIET_HOURS, "notification_opt_outs": ["marketing"]}
    assert _ok(gateway.patch(PREFERENCES, headers=auth, json={
        "quiet_hours": QUIET_HOURS, "notification_opt_outs": ["marketing"]}))["preferences"] == preferences
    me = _ok(gateway.get(ME, headers=auth))
    assert (me["display_name"], me["preferred_language"], me["preferences"]) == ("Priya Raman", "ta-IN", preferences)

    # The events log has each edit, naming the fields that changed and never their values.
    assert _at_least(2, lambda: _events(platform, "profile.updated", identity_id=x)) == [
        {"source": "user-profile", "data": {"identity_id": x, "fields": ["display_name", "preferred_language"]}},
        {"source": "user-profile", "data": {"identity_id": x, "fields": ["notification_opt_outs", "quiet_hours"]}}]
    # And the audit chain has both edits. It has no second account record: the person's requests made none.
    records = _at_least(2, lambda: _profile_records_by(platform, x))
    assert [(r["action"], r["details"]) for r in records] == [
        ("user_profile.account.updated", {"fields": ["display_name", "preferred_language"]}),
        ("user_profile.preferences.updated", {"fields": ["notification_opt_outs", "quiet_hours"]})]
    verdict = _ok(httpx.get(platform.url("audit") + "/internal/v1/audit/verify",
                            headers=platform.service_headers("user-profile", "audit"), timeout=10))
    assert verdict["ok"] is True and verdict["personal_ok"] is True, verdict

    for database in ("user-profile", "events", "audit"):
        # The AALAI ID is an identifier, kept in clear: a scan that finds it would find the name too.
        assert _columns_holding(platform, database, x), database
        assert _columns_holding(platform, database, "Priya") == [], database
    for service in ("gateway", "user-profile", "events", "audit"):
        assert "Priya" not in (platform.root / f"{service}.log").read_text(errors="replace"), service


def test_guardian_adds_a_minor_through_the_gateway(platform, gateway):
    guardian = _register(gateway, "mobile", _mobile())  # a guardian needs a verified mobile
    headers = {**guardian["auth"], "Idempotency-Key": "e2e-" + new_ulid()}
    body = {"display_name": "Anu Raman", "guardian_evidence": EVIDENCE}
    added = _ok(gateway.post(DEPENDENTS, headers=headers, json=body), 201)
    link_id, minor = added["link_id"], added["dependent"]["aalai_id"]
    assert (added["type"], added["dependent"], added["verification"]["method"]) == (
        "guardian", {"aalai_id": minor, "display_name": "Anu Raman", "preferred_language": "en"},
        "self_declaration+verified_mobile")
    # A double tap: the gateway passes the key on, and the same link comes back.
    assert _ok(gateway.post(DEPENDENTS, headers=headers, json=body)) == added

    # identity minted the minor: a person with an AALAI ID and no identifier, so with no way to sign in.
    assert _rows(platform, "identity", "select kind, status from identities where id = :id", id=minor) == [
        {"kind": "user", "status": "active"}]
    assert _rows(platform, "identity", "select id from identity_credentials where identity_id = :id", id=minor) == []

    assert _ok(gateway.get(DEPENDENTS, headers=guardian["auth"]))["dependents"] == [added]
    edited = _ok(gateway.patch(f"{DEPENDENTS}/{link_id}", headers=guardian["auth"],
                               json={"display_name": "Anu R", "preferred_language": "ta-IN"}))
    assert edited["dependent"] == {"aalai_id": minor, "display_name": "Anu R", "preferred_language": "ta-IN"}
    assert _ok(gateway.get(DEPENDENTS, headers=guardian["auth"]))["dependents"] == [edited]
    assert _at_least(1, lambda: _events(platform, "dependent.linked", link_id=link_id)) == [
        {"source": "user-profile", "data": {"link_id": link_id, "type": "guardian", "holder_id": guardian["aalai_id"],
                                            "dependent_id": minor}}]


def test_family_delegate_invite_accept_and_end_through_the_gateway(platform, gateway):
    adult, delegate = _register(gateway, "email", _email()), _register(gateway, "email", _email())
    for person, name in ((adult, "Meena Iyer"), (delegate, "Arjun Iyer")):
        _ok(gateway.patch(ME, headers=person["auth"], json={"display_name": name}))
    as_adult = {"aalai_id": adult["aalai_id"], "display_name": "Meena Iyer"}
    as_delegate = {"aalai_id": delegate["aalai_id"], "display_name": "Arjun Iyer"}

    invite = _ok(gateway.post(DELEGATIONS, headers=adult["auth"], json={}), 201)
    accepted = _ok(gateway.post(DELEGATIONS + ":accept", headers=delegate["auth"],
                                json={"invite_code": invite["invite_code"]}), 201)
    link_id, linked_at = accepted["link_id"], accepted["created_at"]
    assert (accepted["type"], accepted["grantor"]) == ("family_delegate", as_adult)
    # Each side lists the link with the other's name, and the invite it used is no longer open.
    assert _ok(gateway.get(DELEGATIONS, headers=adult["auth"])) == {
        "delegates": [{"link_id": link_id, "delegate": as_delegate, "created_at": linked_at}],
        "delegated_to_me": [], "invites": []}
    assert _ok(gateway.get(DELEGATIONS, headers=delegate["auth"])) == {
        "delegates": [], "delegated_to_me": [{"link_id": link_id, "grantor": as_adult, "created_at": linked_at}],
        "invites": []}

    _ok(gateway.delete(f"{DELEGATIONS}/{link_id}", headers=adult["auth"]), 204)
    for person in (adult, delegate):
        assert _ok(gateway.get(DELEGATIONS, headers=person["auth"])) == {
            "delegates": [], "delegated_to_me": [], "invites": []}
    link = {"link_id": link_id, "type": "family_delegate", "holder_id": delegate["aalai_id"],
            "dependent_id": adult["aalai_id"]}
    assert _at_least(1, lambda: _events(platform, "dependent.unlinked", link_id=link_id)) == [
        {"source": "user-profile", "data": {**link, "reason": "revoked"}}]
    assert _events(platform, "dependent.linked", link_id=link_id) == [{"source": "user-profile", "data": link}]
