"""E2E fixture: real service processes on the test ports, on a throwaway Postgres and Redis."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest
from sqlalchemy import text

from aalai_common.config import REPO_ROOT
from aalai_common.db import Database
from aalai_common.migrate import apply_migrations
from aalai_common.service_auth import ServiceSigner, generate_service_keys
from aalai_common.testing import TempRedis

SERVICES_FILE = REPO_ROOT / "shared" / "security" / "services.test.json"
DIRECTORY: dict[str, str] = json.loads(SERVICES_FILE.read_text())
PROBE = Path(__file__).with_name("probe_service.py")
COMMANDS = {
    "events": [sys.executable, "-m", "aalai_events.main"],
    "audit": [sys.executable, "-m", "aalai_audit.main"],
    "identity": [sys.executable, "-m", "aalai_identity.main"],
    "authentication": [sys.executable, "-m", "aalai_authentication.main"],
    "user-profile": [sys.executable, "-m", "aalai_user_profile.main"],
    "probe": [sys.executable, str(PROBE)],
    "gateway": [sys.executable, "-m", "aalai_gateway.main"],
}
DATABASES = {name: f"aalaipf_{name}_test" for name in ("events", "audit", "identity", "authentication", "probe")}
DATABASES["user-profile"] = "aalaipf_user_profile_test"  # ServiceSettings.db_name turns "-" into "_"


def _port_busy(url: str) -> bool:
    u = urlparse(url)
    with socket.socket() as s:
        return s.connect_ex((u.hostname, u.port)) == 0


class Platform:
    def __init__(self, root: Path, env: dict[str, str], db_urls: dict[str, str], keys: Path):
        self.root, self.env, self.db_urls, self.keys = root, env, db_urls, keys
        self.procs: dict[str, subprocess.Popen] = {}
        self._dbs: dict[str, Database] = {}

    def url(self, name: str) -> str:
        return DIRECTORY[name]

    def db(self, name: str) -> Database:
        if name not in self._dbs:
            self._dbs[name] = Database(self.db_urls[name], pool_size=2)
        return self._dbs[name]

    def service_headers(self, caller: str, target: str) -> dict[str, str]:
        return {"Authorization": "Bearer " + ServiceSigner(caller, self.keys).token(target)}

    def log_tail(self, name: str, lines: int = 40) -> str:
        path = self.root / f"{name}.log"
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:]) if path.exists() else ""

    def start(self, name: str, timeout_s: float = 15.0) -> None:
        env = dict(self.env)
        if name in self.db_urls:
            env["AALAI_DATABASE_URL"] = self.db_urls[name]
        log = open(self.root / f"{name}.log", "ab")
        self.procs[name] = subprocess.Popen(COMMANDS[name], env=env, cwd=REPO_ROOT, stdout=log,
                                            stderr=subprocess.STDOUT)
        log.close()
        deadline = time.monotonic() + timeout_s
        while True:
            if self.procs[name].poll() is not None:
                raise RuntimeError(f"{name} exited early:\n{self.log_tail(name)}")
            try:
                if httpx.get(self.url(name) + "/healthz", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"{name} not healthy after {timeout_s}s:\n{self.log_tail(name)}")
            time.sleep(0.1)

    def stop(self, name: str) -> None:
        proc = self.procs.pop(name, None)
        if proc is None or proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    def wait_for_subscription(self, subscriber: str, timeout_s: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self.db("events").transaction() as c:
                if c.execute(text("select 1 from subscriptions where subscriber = :s"), {"s": subscriber}).first():
                    return
            time.sleep(0.1)
        raise RuntimeError(f"{subscriber} never subscribed:\n{self.log_tail(subscriber)}")

    def close(self) -> None:
        for name in reversed(list(self.procs)):
            self.stop(name)
        for d in self._dbs.values():
            d.dispose()


@pytest.fixture(scope="session")
def platform(pg, tmp_path_factory):
    busy = [n for n in COMMANDS if _port_busy(DIRECTORY[n])]
    if busy:
        pytest.fail(f"E2E ports already in use: {', '.join(f'{n} {DIRECTORY[n]}' for n in busy)}")
    root = tmp_path_factory.mktemp("e2e")
    keys = root / "keys"
    generate_service_keys(sorted(DIRECTORY), keys)
    redis = TempRedis.start(root / "redis")
    template = pg.url_for("{db}")
    subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "migrate_all.py"), "--env", "test",
                    "--url-template", template], check=True, capture_output=True)
    db_urls = {name: template.format(db=db) for name, db in DATABASES.items()}
    apply_migrations(pg.create_database(DATABASES["probe"]), [])
    env = {k: v for k, v in os.environ.items() if not k.startswith("AALAI_")}
    env.update({"AALAI_ENV": "test", "AALAI_SERVICES_FILE": str(SERVICES_FILE), "AALAI_KEYS_DIR": str(keys),
                "AALAI_REDIS_URL": redis.url, "AALAI_OUTBOX_INTERVAL_S": "0.2", "PYTHONUNBUFFERED": "1",
                # Tokens are issued and checked under the gateway's public address.
                "AALAI_AUTH_ISSUER": DIRECTORY["gateway"],
                "AALAI_GATEWAY_EXTRA_ROUTES": json.dumps([["/v1/probe", "probe"]]),
                # Every E2E request comes from 127.0.0.1: the suite would otherwise share one client's limits.
                "AALAI_GATEWAY_RATE_LIMIT_OTP": "1000", "AALAI_GATEWAY_RATE_LIMIT_ALL": "10000"})
    p = Platform(root, env, db_urls, keys)
    try:
        p.start("events")
        p.start("audit")
        p.wait_for_subscription("audit")  # nothing may publish before audit is subscribed
        p.start("identity")
        p.start("authentication")
        p.wait_for_subscription("authentication")  # device.revoked: published only to who has subscribed
        p.start("user-profile")
        p.wait_for_subscription("user-profile")  # user.registered, likewise
        p.start("probe")
        p.start("gateway")
        yield p
    finally:
        p.close()
        redis.stop()
