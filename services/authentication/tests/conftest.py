"""Shared fixtures for the authentication service tests."""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aalai_authentication import MIGRATIONS_DIR
from aalai_authentication.main import build_app
from aalai_authentication.sessions import identity_kind, start_session
from aalai_authentication.settings import AuthSettings
from aalai_common.context import RequestContext
from aalai_common.kv import MemoryKV
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner, generate_service_keys
from aalai_common.uow import unit_of_work

# Test helpers beside this file (fake_identity.py) are imported by name.
if str(Path(__file__).parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).parent))

from fake_identity import FakeIdentity  # noqa: E402

SERVICES = ["authentication", "identity", "events", "audit", "authorization", "probe"]
ISSUER = "https://auth.aalai.test"
CLIENT_IP, CLIENT_UA = "203.0.113.7", "TestPhone/1.0"


class Clock:
    """The app's clock: real time, moved ``offset`` seconds when a test sets it."""

    offset: float = 0.0

    def __call__(self) -> float:
        return time.time() + self.offset


class SwitchKV(MemoryKV):
    """A MemoryKV whose reads or writes fail, as when Redis cannot be reached."""

    reads_down = False
    writes_down = False

    def _fail(self, down: bool) -> None:
        if down:
            raise ConnectionError("key-value store unreachable (test)")

    def get(self, key):
        self._fail(self.reads_down)
        return super().get(key)

    def set(self, key, value, ttl_s=None):
        self._fail(self.writes_down)
        super().set(key, value, ttl_s)

    def setnx(self, key, value, ttl_s):
        self._fail(self.writes_down)
        return super().setnx(key, value, ttl_s)

    def incr(self, key, ttl_s=None):
        self._fail(self.writes_down)
        return super().incr(key, ttl_s)

    def delete(self, key):
        self._fail(self.writes_down)
        super().delete(key)


@pytest.fixture
def env(pg, tmp_path):
    keys = tmp_path / "keys"
    generate_service_keys(SERVICES, keys)
    services = tmp_path / "services.json"
    services.write_text(json.dumps({n: f"http://{n}.test" for n in SERVICES}))
    url = pg.create_database()
    apply_migrations(url, [MIGRATIONS_DIR])
    settings = AuthSettings(service_name="authentication", port=0, env="test", database_url=url,
                            keys_dir=keys, services_file=services, auth_issuer=ISSUER)
    kv, clock, identity = SwitchKV(), Clock(), FakeIdentity()
    app = build_app(settings, kv=kv, clock=clock, identity=identity)
    client = TestClient(app, raise_server_exceptions=False)

    def now() -> datetime:
        return datetime.fromtimestamp(clock(), timezone.utc)

    def sign_in(identity_id: str | None = None, *, device_id: str | None = None, amr=("otp",),
                client_id: str | None = None) -> dict:
        """A session as a sign-in flow starts it, with its first refresh and access tokens."""
        identity_id = identity_id or identity.create_identity("user")["id"]
        with unit_of_work(app.state.db, RequestContext.system("authentication")) as uow:
            session_id, refresh_token = start_session(
                uow, identity_id=identity_id, device_id=device_id, amr=list(amr), client_id=client_id,
                ip=CLIENT_IP, user_agent=CLIENT_UA, now=now(), settings=settings)
        access_token = app.state.issuer.access_token(sub=identity_id, kind=identity_kind(identity_id),
                                                     sid=session_id, client_id=client_id, amr=amr)
        return {"identity_id": identity_id, "session_id": session_id, "refresh_token": refresh_token,
                "access_token": access_token, "auth": {"Authorization": "Bearer " + access_token}}

    def service_auth(caller: str) -> dict:
        return {"Authorization": "Bearer " + ServiceSigner(caller, keys).token("authentication")}

    yield {"app": app, "client": client, "db": app.state.db, "kv": kv, "clock": clock, "now": now,
           "identity": identity, "keys": keys, "settings": settings, "sign_in": sign_in,
           "service_auth": service_auth}
    # Its pooled connections, closed now rather than whenever the app is collected: the test cluster's
    # connection slots are shared by the whole run.
    app.state.db.dispose()
