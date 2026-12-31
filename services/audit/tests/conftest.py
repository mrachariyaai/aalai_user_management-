"""Shared fixtures for the audit service tests."""
import json

import pytest
from fastapi.testclient import TestClient

from aalai_common.config import ServiceSettings
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import generate_service_keys
from aalai_common.testing import TestIssuer
from aalai_audit import MIGRATIONS_DIR
from aalai_audit.main import build_app

SERVICES = ["audit", "events", "probe", "authorization", "authentication"]


@pytest.fixture
def env(pg, tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(SERVICES, keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in SERVICES}))
    url = pg.create_database()
    apply_migrations(url, [MIGRATIONS_DIR])
    settings = ServiceSettings(service_name="audit", port=0, env="test", database_url=url,
                               keys_dir=keys, services_file=services)
    issuer = TestIssuer()
    kv = MemoryKV()
    app = build_app(settings, kv=kv, verifier=issuer.verifier(kv))
    return {"app": app, "db": app.state.db, "keys": keys, "issuer": issuer, "url": url,
            "client": TestClient(app, raise_server_exceptions=False)}
