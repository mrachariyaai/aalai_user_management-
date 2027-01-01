"""A person edits their account data and preferences: validated, encrypted, and never in events,
audit details or logs."""
import json
import logging
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import text

from aalai_common.ids import new_id
from aalai_common.keys import FieldCipher, LocalKeyManager
from aalai_user_profile.accounts import ACCOUNT_KEY_LABEL
from aalai_user_profile.api import ACCOUNT_RULES, PREFERENCE_RULES, AccountChanges, PreferenceChanges
from aalai_user_profile.api_dependents import DEPENDENT_RULES

ME = "/v1/users/me"
PREFERENCES = "/v1/users/me/preferences"
QUIET = {"start": "22:00", "end": "07:00", "timezone": "Asia/Kolkata"}


@pytest.fixture
def person(env):
    x = new_id("usr")
    return x, env["user_auth"](x)


def _rows(env, sql, **params):
    with env["db"].transaction() as conn:
        return conn.execute(text(sql), params).all()


def _outbox(env, type):
    return [r.data for r in _rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def _audits(env):
    return _outbox(env, "audit.recorded")


def _updates(env):
    return _outbox(env, "profile.updated")


def _get(env, auth):
    resp = env["client"].get(ME, headers=auth)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _patch(env, auth, body, path=ME):
    return env["client"].patch(path, json=body, headers=auth)


def _ok(env, auth, body, path=ME):
    resp = _patch(env, auth, body, path)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _refused(resp, code):
    assert resp.status_code == 422 and resp.json()["error"]["code"] == code, resp.text


def test_edit_name_and_language_round_trip(env, person):
    x, auth = person
    body = _ok(env, auth, {"display_name": " Priya Raman ", "preferred_language": "ta-in"})
    assert (body["aalai_id"], body["display_name"], body["preferred_language"]) == (x, "Priya Raman", "ta-IN")
    assert _get(env, auth) == body


@pytest.mark.parametrize("name", ["", "   ", "a" * 101, "Priya\u202eRaman", "Priya\u2066x", "Priya\x07",
                                  "Pri\nya", "\ufeffPriya", "Priya\x00", "Priya\u200eRaman",
                                  "Priya\u2028Raman", "Priya\u2029Raman", "Priya\u061cRaman", "Priya\u200bRaman",
                                  "Priya\u2060Raman", "\u200b", "\u200d", "\u00ad", "- . -"])
def test_display_name_rules(env, person, name):
    _, auth = person
    resp = _patch(env, auth, {"display_name": name})
    _refused(resp, "invalid_display_name")
    assert "Priya" not in resp.text and "aaaa" not in resp.text
    assert _get(env, auth)["display_name"] is None


def test_display_name_rules_refuse_a_lone_surrogate(env, person):
    _, auth = person
    resp = env["client"].patch(ME, content=b'{"display_name": "\\ud800"}',
                               headers={**auth, "Content-Type": "application/json"})
    _refused(resp, "invalid_display_name")
    assert _get(env, auth)["display_name"] is None


@pytest.mark.parametrize("name, stored", [
    ("Jose\u0301", "Jos\u00e9"),
    ("\u0d15\u0d3e\u0d30\u0d4d\u200d\u0d24\u0d4d\u0d24\u0d3f\u0d15\u0d4d",) * 2,
    ("\u0645\u06cc\u200c\u0631\u0632\u0627",) * 2,  # Persian, with a ZWNJ
    ("a" * 100,) * 2,
])
def test_display_name_rules_accept_real_names(env, person, name, stored):
    _, auth = person
    assert _ok(env, auth, {"display_name": name})["display_name"] == stored
    assert _get(env, auth)["display_name"] == stored


def test_display_name_null_clears_it(env, person):
    x, auth = person
    _ok(env, auth, {"display_name": "Priya Raman", "preferred_language": "hi"})
    body = _ok(env, auth, {"display_name": None})
    assert body["display_name"] is None and body["preferred_language"] == "hi"
    assert _updates(env)[-1] == {"identity_id": x, "fields": ["display_name"]}


@pytest.mark.parametrize("given, stored", [("hi", "hi"), ("ta-IN", "ta-IN"), ("zh-Hant-TW", "zh-Hant-TW"),
                                           ("es-419", "es-419"), ("ZH-hANT-tw", "zh-Hant-TW")])
def test_language_tag_rules(env, person, given, stored):
    _, auth = person
    assert _ok(env, auth, {"preferred_language": given})["preferred_language"] == stored


@pytest.mark.parametrize("given", ["english", "", "t", "ta_IN", "hi\n", None])
def test_language_tag_rules_refuse(env, person, given):
    _, auth = person
    _refused(_patch(env, auth, {"preferred_language": given}), "invalid_language")
    assert _get(env, auth)["preferred_language"] == "en"


def test_edit_preferences_round_trip(env, person):
    x, auth = person
    changes = {"channels": ["push", "email"], "quiet_hours": QUIET, "notification_opt_outs": ["marketing"]}
    body = _ok(env, auth, changes, PREFERENCES)
    assert body["aalai_id"] == x and body["preferences"] == changes
    assert _get(env, auth) == body
    partial = _ok(env, auth, {"channels": ["sms"]}, PREFERENCES)
    assert partial["preferences"] == {**changes, "channels": ["sms"]}


@pytest.mark.parametrize("channels", [[], ["sms", "sms"], ["fax"],
                                      ["in_app", "email", "sms", "whatsapp", "push", "email"],
                                      [{}], None])
def test_channel_rules(env, person, channels):
    _, auth = person
    _refused(_patch(env, auth, {"channels": channels}, PREFERENCES), "invalid_channels")
    assert _get(env, auth)["preferences"]["channels"] == ["in_app", "email", "sms"]


def test_channel_rules_keep_the_order(env, person):
    _, auth = person
    body = _ok(env, auth, {"channels": ["whatsapp", "in_app"]}, PREFERENCES)
    assert body["preferences"]["channels"] == ["whatsapp", "in_app"]


def test_quiet_hours_rules(env, person):
    _, auth = person
    assert _ok(env, auth, {"quiet_hours": QUIET}, PREFERENCES)["preferences"]["quiet_hours"] == QUIET
    bad = [{**QUIET, "end": "22:00"}, {**QUIET, "start": "24:00"}, {**QUIET, "start": "7:00"},
           {**QUIET, "end": "07:00\n"}, {**QUIET, "start": 2200}, {**QUIET, "timezone": "Mars/Olympus"},
           {**QUIET, "timezone": "../../etc/passwd"}, {**QUIET, "timezone": ["Asia/Kolkata"]},
           {"start": "22:00", "end": "07:00"}, {**QUIET, "days": "all"}, {},
           {**QUIET, "timezone": "localtime"}, {**QUIET, "timezone": "Factory"}]  # listed by zoneinfo, no place's
    for value in bad:
        resp = _patch(env, auth, {"quiet_hours": value}, PREFERENCES)
        _refused(resp, "invalid_quiet_hours")
        assert "Olympus" not in resp.text and "passwd" not in resp.text
    assert _get(env, auth)["preferences"]["quiet_hours"] == QUIET
    assert _ok(env, auth, {"quiet_hours": None}, PREFERENCES)["preferences"]["quiet_hours"] is None


@pytest.mark.parametrize("listed", [set(), {"localtime", "Factory"}], ids=["none", "no_place"])
def test_without_a_time_zone_database_the_rules_do_not_load(listed):
    """Quiet hours would refuse every time zone: the service fails at start instead, and says what is missing."""
    script = f"import zoneinfo; zoneinfo.available_timezones = lambda: {listed!r}; import aalai_user_profile.rules"
    run = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert run.returncode != 0 and "tzdata" in run.stderr.splitlines()[-1], run.stderr


def test_security_notices_cannot_be_opted_out(env, person):
    _, auth = person
    for value, code in ((["security"], "security_always_delivered"),
                        (["marketing", "security"], "security_always_delivered"),
                        (["marketing", "marketing"], "invalid_opt_outs"),
                        (["newsletter"], "invalid_opt_outs"),
                        ([{}], "invalid_opt_outs"),
                        (None, "invalid_opt_outs")):
        _refused(_patch(env, auth, {"notification_opt_outs": value}, PREFERENCES), code)
    assert _get(env, auth)["preferences"]["notification_opt_outs"] == []
    body = _ok(env, auth, {"notification_opt_outs": ["marketing", "transactional"]}, PREFERENCES)
    assert body["preferences"]["notification_opt_outs"] == ["transactional", "marketing"]


@pytest.mark.parametrize("path, body", [(PREFERENCES, {"quiet_hour": None}),
                                        (ME, {"display_name": "x", "role": "admin"})])
def test_unknown_fields_are_refused(env, person, path, body):
    _, auth = person
    assert _patch(env, auth, body, path).status_code == 422
    assert _get(env, auth)["display_name"] is None and _updates(env) == []


@pytest.mark.parametrize("path, body, code", [
    (ME, {"preferred_language": "english", "display_name": ""}, "invalid_display_name"),
    (PREFERENCES, {"notification_opt_outs": ["newsletter"], "quiet_hours": {}, "channels": []}, "invalid_channels"),
])
def test_of_several_bad_fields_the_first_declared_decides(env, person, path, body, code):
    """The same body always answers the same error: the fields are checked in their declared order, not the body's or
    a set's."""
    _, auth = person
    _refused(_patch(env, auth, body, path), code)


@pytest.mark.parametrize("path", [ME, PREFERENCES])
def test_edits_require_a_direct_user(env, path):
    x = new_id("usr")
    resp = _patch(env, env["user_auth"](x, client_id=new_id("app")), {}, path)
    assert resp.status_code == 403 and resp.json()["error"]["code"] == "user_required", resp.text
    assert _rows(env, "select 1 from users") == []


def test_profile_updated_lists_changed_fields_only(env, person):
    x, auth = person
    _ok(env, auth, {"preferred_language": "hi"})
    assert _updates(env) == [{"identity_id": x, "fields": ["preferred_language"]}]
    _ok(env, auth, {"channels": ["in_app", "email", "sms"], "quiet_hours": QUIET}, PREFERENCES)
    assert _updates(env)[-1] == {"identity_id": x, "fields": ["quiet_hours"]}


@pytest.mark.parametrize("path, body", [
    (ME, {"display_name": "Priya Raman", "preferred_language": "ta-IN"}),
    (PREFERENCES, {"channels": ["sms"], "quiet_hours": QUIET, "notification_opt_outs": ["marketing"]}),
])
def test_patch_with_same_values_emits_nothing(env, person, path, body):
    _, auth = person
    _get(env, auth)
    _ok(env, auth, body, path)
    updates, audits = _updates(env), _audits(env)
    before = _get(env, auth)
    sealed = "select u.account_enc, p.preferences_enc from users u join user_preferences p on p.identity_id = u.id"
    stored = _rows(env, sealed)
    assert _ok(env, auth, body, path) == before
    assert _rows(env, sealed) == stored
    assert _updates(env) == updates
    assert [r["action"] for r in _audits(env)[len(audits):]] == [f"http.PATCH {path}"]


def test_concurrent_patches_of_different_fields_both_survive(env, person):
    _, auth = person
    _get(env, auth)
    zones = ["Asia/Kolkata", "Europe/London"]
    with ThreadPoolExecutor(max_workers=3) as pool:
        for i in range(20):
            start = Barrier(3)
            quiet = {**QUIET, "start": f"{i % 24:02d}:30", "timezone": zones[i % 2]}
            patches = [(ME, {"display_name": f"Name {i}"}),
                       (ME, {"preferred_language": ["hi", "ta"][i % 2]}),
                       (PREFERENCES, {"quiet_hours": quiet})]

            def send(patch):
                start.wait()
                return _patch(env, auth, patch[1], patch[0])

            for resp in pool.map(send, patches):
                assert resp.status_code == 200, resp.text
            body = _get(env, auth)
            assert (body["display_name"], body["preferred_language"], body["preferences"]["quiet_hours"]) == (
                f"Name {i}", ["hi", "ta"][i % 2], quiet)


def test_account_values_appear_nowhere_in_plaintext(env, person, caplog):
    _, auth = person
    caplog.set_level(logging.DEBUG)
    _ok(env, auth, {"display_name": "Priya Raman"})
    _ok(env, auth, {"quiet_hours": QUIET}, PREFERENCES)
    _refused(_patch(env, auth, {"display_name": "Priya\x07"}), "invalid_display_name")
    columns = _rows(env, "select table_schema, table_name, column_name from information_schema.columns"
                         " where data_type in ('text', 'jsonb', 'character varying')"
                         " and table_schema not in ('pg_catalog', 'information_schema')")
    assert {"users", "user_preferences", "event_outbox"} <= {c.table_name for c in columns}
    for schema, table, column in columns:
        for (value,) in _rows(env, f'select "{column}"::text from "{schema}"."{table}"'):
            assert not re.search("Priya|Kolkata", value or ""), (table, column)
    assert "Priya" not in caplog.text and "Kolkata" not in caplog.text


@pytest.mark.parametrize("path, body, field", [
    (ME, {"preferred_language": "hi"}, "preferred_language"),
    (PREFERENCES, {"channels": ["sms"]}, "channels"),
])
def test_edit_creates_the_account_if_missing(env, person, path, body, field):
    x, auth = person
    reply = _ok(env, auth, body, path)
    assert reply["aalai_id"] == x and _get(env, auth) == reply
    created = [r for r in _audits(env) if r["action"] == "user_profile.account.created"]
    assert [r["details"] for r in created] == [{"trigger": "request"}]
    assert _updates(env) == [{"identity_id": x, "fields": [field]}]


def test_edits_are_audited_with_field_names_only(env, person):
    x, auth = person
    _get(env, auth)
    written = len(_audits(env))
    _ok(env, auth, {"preferred_language": "ta-IN", "display_name": "Priya Raman"})
    _ok(env, auth, {"quiet_hours": QUIET, "channels": ["push"]}, PREFERENCES)
    records = _audits(env)[written:]
    assert [(r["action"], r["details"]) for r in records] == [
        ("user_profile.account.updated", {"fields": ["display_name", "preferred_language"]}),
        ("user_profile.preferences.updated", {"fields": ["channels", "quiet_hours"]}),
    ]
    for record in records:
        assert record["actor_id"] == x and record["result"] == "success"
        assert record["resource_id"] is None and record["subject_pseudonym"] is None
    assert not re.search("Priya|Kolkata|ta-IN|push", json.dumps(records))


def _reseal(env, identity_id, table, value):
    """Store ``value`` as the person's account (table users) or preferences (user_preferences), sealed as the service
    seals them: what a row written before a later plan added a field holds."""
    cipher = FieldCipher(LocalKeyManager.load_or_create(env["settings"].master_key_path).derive(ACCOUNT_KEY_LABEL))
    column, key = {"users": ("account_enc", "id"), "user_preferences": ("preferences_enc", "identity_id")}[table]
    with env["db"].transaction() as conn:
        conn.execute(text(f"update {table} set {column} = :enc where {key} = :id"),
                     {"id": identity_id, "enc": cipher.encrypt(json.dumps(value), aad=f"{table}:{identity_id}")})


def test_an_account_stored_without_a_field_reads_it_as_the_default(env, person):
    x, auth = person
    _get(env, auth)
    _reseal(env, x, "users", {"display_name": "Priya Raman"})  # no preferred_language
    body = _get(env, auth)
    assert (body["display_name"], body["preferred_language"]) == ("Priya Raman", "en")
    assert _ok(env, auth, {"preferred_language": "hi"})["preferred_language"] == "hi"
    assert _updates(env) == [{"identity_id": x, "fields": ["preferred_language"]}]
    assert _get(env, auth)["display_name"] == "Priya Raman"


def test_preferences_stored_without_a_field_read_it_as_the_default(env, person):
    x, auth = person
    _get(env, auth)
    _reseal(env, x, "user_preferences", {"channels": ["sms"], "quiet_hours": QUIET})  # no notification_opt_outs
    body = _ok(env, auth, {"notification_opt_outs": ["marketing"]}, PREFERENCES)
    assert body["preferences"] == {"channels": ["sms"], "quiet_hours": QUIET, "notification_opt_outs": ["marketing"]}
    assert _updates(env) == [{"identity_id": x, "fields": ["notification_opt_outs"]}]
    _reseal(env, x, "user_preferences", {"channels": ["sms"], "quiet_hours": QUIET})
    assert _get(env, auth)["preferences"] == {"channels": ["sms"], "quiet_hours": QUIET, "notification_opt_outs": []}


@pytest.mark.parametrize("body, rules_", [(AccountChanges, ACCOUNT_RULES), (PreferenceChanges, PREFERENCE_RULES),
                                          (AccountChanges, DEPENDENT_RULES)],
                         ids=["account", "preferences", "dependent"])
def test_every_field_of_an_edit_has_a_rule(body, rules_):
    """A field added to a PATCH body without a rule would answer 500 (a KeyError) instead of being checked."""
    assert set(body.model_fields) == set(rules_)
