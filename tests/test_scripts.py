import subprocess
import sys

from sqlalchemy import text

from aalai_common.config import REPO_ROOT
from aalai_common.db import Database

MIGRATE_ALL = str(REPO_ROOT / "scripts" / "migrate_all.py")


def test_services_conf_lists_events_audit_identity_authentication_user_profile_gateway_in_start_order():
    lines = [l for l in (REPO_ROOT / "scripts" / "services.conf").read_text().splitlines()
             if l.strip() and not l.lstrip().startswith("#")]
    entries = [tuple(l.split("|")) for l in lines]
    assert entries == [("events", "8111", "aalai_events.main"), ("audit", "8112", "aalai_audit.main"),
                       ("identity", "8101", "aalai_identity.main"),
                       ("authentication", "8102", "aalai_authentication.main"),
                       ("user-profile", "8103", "aalai_user_profile.main"),
                       ("gateway", "8100", "aalai_gateway.main")]


def test_services_conf_ports_match_the_dev_service_directory():
    import json

    directory = json.loads((REPO_ROOT / "shared" / "security" / "services.json").read_text())
    for line in (REPO_ROOT / "scripts" / "services.conf").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, port, _ = line.split("|")
            assert directory[name] == f"http://127.0.0.1:{port}"


def test_migrate_all_creates_and_migrates_each_service_database(pg):
    template = pg.url_for("{db}_unit")
    for _ in range(2):  # idempotent
        run = subprocess.run([sys.executable, MIGRATE_ALL, "--env", "test", "--url-template", template],
                             capture_output=True, text=True)
        assert run.returncode == 0, run.stderr
    assert "aalaipf_events_test_unit" in run.stdout and "aalaipf_audit_test_unit" in run.stdout
    assert "aalaipf_identity_test_unit" in run.stdout and "aalaipf_authentication_test_unit" in run.stdout
    assert "aalaipf_user_profile_test_unit" in run.stdout
    assert "gateway" not in run.stdout  # no database
    for db, table in [("aalaipf_events_test_unit", "deliveries"), ("aalaipf_audit_test_unit", "audit_events"),
                      ("aalaipf_identity_test_unit", "identities"), ("aalaipf_authentication_test_unit", "sessions"),
                      ("aalaipf_user_profile_test_unit", "users")]:
        d = Database(template.format(db=db.removesuffix("_unit")))
        with d.transaction() as c:
            assert c.execute(text("select to_regclass(:t) is not null"), {"t": table}).scalar()
            assert c.execute(text("select to_regclass('event_outbox') is not null")).scalar()
        d.dispose()
