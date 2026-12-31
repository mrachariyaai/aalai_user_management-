"""Shared fixtures for the user-profile service tests."""
import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner, generate_service_keys
from aalai_common.testing import TestIssuer
from aalai_user_profile import MIGRATIONS_DIR
from aalai_user_profile.main import build_app
from aalai_user_profile.settings import UserProfileSettings

# Test helpers beside this file (profile_fake_identity.py) are imported by name.
if str(Path(__file__).parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).parent))

from profile_fake_identity import ProfileFakeIdentity  # noqa: E402

SERVICES = ["user-profile", "identity", "authentication", "audit", "events", "authorization", "data-vault", "probe"]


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
    settings = UserProfileSettings(service_name="user-profile", port=0, env="test", database_url=url,
                                   keys_dir=keys, services_file=services)
    issuer = TestIssuer()
    kv = MemoryKV()
    identity, clock = ProfileFakeIdentity(), Clock()
    app = build_app(settings, kv=kv, verifier=issuer.verifier(kv), identity=identity, clock=clock)
    client = TestClient(app, raise_server_exceptions=False)

    def service_auth(caller: str) -> dict:
        return {"Authorization": "Bearer " + ServiceSigner(caller, keys).token("user-profile")}

    def user_auth(sub: str, **claims) -> dict:
        return {"Authorization": "Bearer " + issuer.token(sub, **claims)}

    def deliver(event, caller: str = "events"):
        return client.post("/internal/v1/events", json={"event": event.model_dump(mode="json")},
                           headers=service_auth(caller))

    yield {"app": app, "client": client, "db": app.state.db, "kv": kv, "keys": keys, "settings": settings,
           "issuer": issuer, "identity": identity, "clock": clock, "service_auth": service_auth,
           "user_auth": user_auth, "deliver": deliver}
    app.state.db.dispose()  # the test cluster's connection slots are shared by the whole run
