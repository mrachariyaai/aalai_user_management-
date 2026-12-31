import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from aalai_common.context import RequestContext
from aalai_common.tokens import Principal
from aalai_common.uow import platform_unit_of_work
from aalai_common.db import Database
from aalai_common.migrate import apply_migrations, ensure_database
from aalai_common.testing import fresh_database

RLS_SQL = """
create table things (id serial primary key, tenant_id text not null, v text);
alter table things enable row level security;
alter table things force row level security;
create policy tenant_isolation on things
  using (aalai_tenant_visible(tenant_id)) with check (aalai_tenant_visible(tenant_id));
"""


@pytest.fixture
def mig_dir(tmp_path):
    d = tmp_path / "probe" / "migrations"
    d.mkdir(parents=True)
    (d / "0001_things.sql").write_text(RLS_SQL)
    return d


def test_temp_cluster_is_not_shared_server(pg):
    url = pg.create_database()
    assert "/var/run/postgresql" not in url
    assert str(pg.socket_dir) in url


def test_migrations_apply_once(pg, mig_dir):
    url = pg.create_database()
    assert apply_migrations(url, [mig_dir]) == ["common:0000_common", "common:0001_outbox_rejected",
                                             "probe:0001_things"]
    assert apply_migrations(url, [mig_dir]) == []


def test_ensure_database_creates_only_once(pg):
    url = pg.url_for("aalaipf_ensure_probe")
    assert ensure_database(url) is True
    assert ensure_database(url) is False


def test_common_tables_exist(pg, mig_dir):
    db = fresh_database(pg, [mig_dir])
    with db.transaction() as c:
        names = {r[0] for r in c.execute(text(
            "select table_name from information_schema.tables where table_schema='public'"))}
    assert {"event_outbox", "event_inbox", "schema_migrations", "things"} <= names
    db.dispose()


def test_checksum_mismatch_detected(pg, mig_dir):
    db = fresh_database(pg, [mig_dir])
    (mig_dir / "0001_things.sql").write_text(RLS_SQL + "\n-- edited\n")
    with pytest.raises(RuntimeError, match="checksum mismatch: probe:0001_things"):
        apply_migrations(db.url, [mig_dir])
    db.dispose()


def test_tenant_scope_sets_setting(pg, mig_dir):
    db = fresh_database(pg, [mig_dir])
    with db.transaction(tenant_id="ten_X") as c:
        assert c.execute(text("select current_setting('app.tenant_id', true)")).scalar() == "ten_X"
    with db.transaction() as c:
        assert (c.execute(text("select current_setting('app.tenant_id', true)")).scalar() or "") == ""
    db.dispose()


def test_forced_rls_blocks_without_tenant(pg, mig_dir):
    db = fresh_database(pg, [mig_dir])
    for t, v in [("ten_A", "a1"), ("ten_A", "a2"), ("ten_B", "b1")]:
        with db.transaction(tenant_id=t) as c:
            c.execute(text("insert into things (tenant_id, v) values (:t, :v)"), {"t": t, "v": v})
    count = "select count(*) from things"
    with db.transaction() as c:
        assert c.execute(text(count)).scalar() == 0
    with db.transaction(tenant_id="ten_A") as c:
        assert sorted(r[0] for r in c.execute(text("select v from things"))) == ["a1", "a2"]
    admin = RequestContext.system("probe")
    admin.principal = Principal(sub="usr_ADMIN")
    admin.extra["platform_admin"] = True  # set by a PLATFORM route after its admin check
    with platform_unit_of_work(db, admin, purpose="rls test") as uow:
        assert uow.conn.execute(text(count)).scalar() == 3
    with pytest.raises(DBAPIError):
        with db.transaction(tenant_id="ten_A") as c:
            c.execute(text("insert into things (tenant_id, v) values ('ten_B', 'sneaky')"))
    db.dispose()


def test_ping(pg):
    db = Database(pg.create_database())
    assert db.ping() is True
    db.dispose()
    assert Database(pg.url_for("aalaipf_never_created")).ping() is False


def test_test_role_is_not_superuser(pg):
    db = Database(pg.create_database())
    with db.transaction() as c:
        su, bypass = c.execute(text(
            "select rolsuper, rolbypassrls from pg_roles where rolname = current_user")).one()
    assert (su, bypass) == (False, False)
    db.dispose()


def test_temp_redis_is_private_and_stops(tmp_path):
    from aalai_common.kv import RedisKV
    from aalai_common.testing import TempRedis

    r = TempRedis.start(tmp_path / "redis")
    try:
        assert r.url.startswith("unix://")
        kv = RedisKV(r.url, prefix="t:")
        kv.set("a", "1")
        assert kv.get("a") == "1" and kv.incr("n", ttl_s=5) == 1 and kv.ping()
    finally:
        r.stop()
    assert not RedisKV(r.url, prefix="t:").ping()
