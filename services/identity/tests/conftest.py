"""Shared fixtures for the identity service tests."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner, generate_service_keys
from aalai_common.testing import TestIssuer
from aalai_identity import MIGRATIONS_DIR
from aalai_identity.main import build_app
from aalai_identity.settings import IdentitySettings

SERVICES = ["identity", "audit", "events", "probe", "authorization", "authentication", "business-profile",
            "user-profile"]


class Clock:
    """The app's clock: real time until a test sets ``now``."""

    now: float | None = None

    def __call__(self) -> float:
        return time.time() if self.now is None else self.now


@pytest.fixture
def env(pg, tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(SERVICES, keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in SERVICES}))
    url = pg.create_database()
    apply_migrations(url, [MIGRATIONS_DIR])
    settings = IdentitySettings(service_name="identity", port=0, env="test", database_url=url,
                                keys_dir=keys, services_file=services, id_domain="id.aalai.test",
                                public_base_url="https://id.aalai.test")
    issuer = TestIssuer()
    kv = MemoryKV()
    clock = Clock()
    app = build_app(settings, kv=kv, verifier=issuer.verifier(kv), clock=clock)
    client = TestClient(app, raise_server_exceptions=False)

    def service_auth(caller: str) -> dict:
        return {"Authorization": "Bearer " + ServiceSigner(caller, keys).token("identity")}

    def user_auth(sub: str) -> dict:
        return {"Authorization": "Bearer " + issuer.token(sub)}

    def create(kind: str = "user") -> dict:
        resp = client.post("/internal/v1/identities", json={"kind": kind},
                           headers=service_auth("authentication"))
        assert resp.status_code == 201, resp.text
        return resp.json()

    return {"app": app, "issuer": issuer, "db": app.state.db, "keys": keys, "settings": settings, "client": client, "clock": clock,
            "service_auth": service_auth, "user_auth": user_auth, "create": create}
