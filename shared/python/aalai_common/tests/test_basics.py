import re
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aalai_common.config import ServiceDirectory, ServiceSettings
from aalai_common.errors import NotFound, install_error_handlers
from aalai_common.ids import is_valid_id, new_id, new_ulid
from aalai_common.kv import MemoryKV, RedisKV


def test_new_id_format():
    assert re.fullmatch(r"usr_[0-9A-HJKMNP-TV-Z]{26}", new_id("usr"))
    assert is_valid_id(new_id("ten"), "ten")
    assert not is_valid_id(new_id("ten"), "usr")
    assert not is_valid_id("usr_short")


@pytest.mark.parametrize("bad", ["USR", "us", "user", "u1r", ""])
def test_new_id_rejects_bad_prefix(bad):
    with pytest.raises(ValueError):
        new_id(bad)


def test_ulid_time_ordered():
    ids = []
    for _ in range(50):
        ids.append(new_ulid())
        time.sleep(0.002)
    assert ids == sorted(ids)
    assert len(set(ids)) == 50
    assert all(len(i) == 26 for i in ids)


def _app():
    app = FastAPI()
    install_error_handlers(app)

    @app.get("/missing")
    def missing():
        raise NotFound("thing_missing", "No thing")

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret")

    return app


def test_error_envelope():
    r = TestClient(_app()).get("/missing")
    assert r.status_code == 404
    body = r.json()
    assert body["error"]["code"] == "thing_missing"
    assert body["error"]["message"] == "No thing"
    assert body["error"]["request_id"] == "-"


def test_unhandled_error_hides_details():
    r = TestClient(_app(), raise_server_exceptions=False).get("/boom")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal_error"
    assert "secret" not in r.text


def test_settings_derives_test_database():
    s = ServiceSettings(service_name="data-vault", port=1, env="test")
    assert s.effective_database_url.endswith("/aalaipf_data_vault_test?host=/var/run/postgresql")
    d = ServiceSettings(service_name="audit", port=1)
    assert d.effective_database_url == "postgresql+psycopg:///aalaipf_audit?host=/var/run/postgresql"


def test_service_directory(tmp_path):
    p = tmp_path / "s.json"
    p.write_text('{"audit": "http://127.0.0.1:8112"}')
    d = ServiceDirectory.load(p)
    assert d.url("audit") == "http://127.0.0.1:8112"
    assert d.names() == ["audit"]
    with pytest.raises(KeyError):
        d.url("nope")


def test_memory_kv_ttl_and_setnx(monkeypatch):
    kv = MemoryKV()
    now = [100.0]
    monkeypatch.setattr("aalai_common.kv._now", lambda: now[0])
    kv.set("a", "1", ttl_s=10)
    assert kv.get("a") == "1"
    now[0] += 11
    assert kv.get("a") is None
    assert kv.setnx("b", "x", ttl_s=5) is True
    assert kv.setnx("b", "y", ttl_s=5) is False
    assert kv.get("b") == "x"
    assert kv.incr("c", ttl_s=5) == 1
    assert kv.incr("c") == 2
    kv.delete("c")
    assert kv.get("c") is None


def test_redis_kv_roundtrip(tmp_path):
    from aalai_common.testing import TempRedis

    server = TempRedis.start(tmp_path / "redis")  # a private redis-server, never the shared one
    try:
        kv = RedisKV(server.url, prefix="aalaipf:test:")
        kv.set("k", "v", ttl_s=30)
        assert kv.get("k") == "v"
        assert kv.setnx("k", "w", ttl_s=30) is False
        assert kv.incr("n", ttl_s=30) == 1
        assert kv.incr("n", ttl_s=30) == 2
        assert 0 < kv._r.ttl("aalaipf:test:n") <= 30
        assert kv.ping() is True
    finally:
        server.stop()
