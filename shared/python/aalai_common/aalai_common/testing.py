"""Test helpers. Test databases live in a throwaway cluster, never on the shared server."""
from __future__ import annotations

import itertools
import os
import random
import subprocess
from pathlib import Path

from .db import Database
from .migrate import apply_migrations, ensure_database

PG_BIN = Path(os.environ.get("AALAI_PG_BIN", "/usr/lib/postgresql/18/bin"))


class TempPostgres:
    """A private PostgreSQL cluster in a temp directory (socket-only, no TCP listener).

    Services connect as ``aalai_app``, a non-superuser role: superusers bypass row-level
    security even when it is FORCED, so testing as one would hide tenant leaks.
    """

    APP_ROLE = "aalai_app"

    def __init__(self, base: Path, port: int):
        self.base = base
        self.data_dir = base / "data"
        self.socket_dir = base / "sock"
        self.port = port
        self._names = itertools.count(1)

    @classmethod
    def start(cls, base: Path) -> "TempPostgres":
        pg = cls(Path(base), random.randint(20000, 29999))
        pg.socket_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(PG_BIN / "initdb"), "-D", str(pg.data_dir), "-A", "trust",
                        "-E", "UTF8", "--no-sync", "--no-instructions"],
                       check=True, capture_output=True)
        opts = (f"-k {pg.socket_dir} -p {pg.port} -c listen_addresses='' -c fsync=off "
                "-c synchronous_commit=off -c full_page_writes=off -c max_connections=300")
        subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(pg.data_dir), "-o", opts,
                        "-l", str(base / "pg.log"), "-w", "start"], check=True, capture_output=True)
        subprocess.run([str(PG_BIN / "psql"), "-h", str(pg.socket_dir), "-p", str(pg.port),
                        "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                        f"create role {cls.APP_ROLE} login createdb nosuperuser nobypassrls"],
                       check=True, capture_output=True)
        return pg

    def url_for(self, name: str) -> str:
        return (f"postgresql+psycopg://{self.APP_ROLE}@/{name}"
                f"?host={self.socket_dir}&port={self.port}")

    def create_database(self, name: str | None = None) -> str:
        url = self.url_for(name or f"aalaipf_t{next(self._names)}_test")
        ensure_database(url)
        return url

    def stop(self) -> None:
        subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(self.data_dir), "-m", "immediate",
                        "-w", "stop"], capture_output=True)


class TempRedis:
    """A private redis-server on a unix socket in a temp directory (no TCP, nothing persisted)."""

    def __init__(self, base: Path, proc: subprocess.Popen, log):
        self.base = base
        self.socket = base / "redis.sock"
        self.url = f"unix://{self.socket}"
        self._proc, self._log = proc, log

    @classmethod
    def start(cls, base: Path, timeout_s: float = 10.0) -> "TempRedis":
        import time

        base = Path(base)
        base.mkdir(parents=True, exist_ok=True)
        binary = os.environ.get("AALAI_REDIS_SERVER", "redis-server")
        log = open(base / "redis.log", "ab")
        proc = subprocess.Popen([binary, "--port", "0", "--unixsocket", str(base / "redis.sock"),
                                 "--unixsocketperm", "700", "--save", "", "--appendonly", "no",
                                 "--dir", str(base)], stdout=log, stderr=subprocess.STDOUT)
        r = cls(base, proc, log)
        deadline = time.monotonic() + timeout_s
        while not r.socket.exists():
            if proc.poll() is not None or time.monotonic() > deadline:
                r.stop()
                raise RuntimeError(f"redis-server did not start; see {base / 'redis.log'}")
            time.sleep(0.05)
        return r

    def stop(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        self._log.close()


def fresh_database(pg: TempPostgres, dirs: list[Path]) -> Database:
    """A brand-new, migrated database in the throwaway cluster."""
    url = pg.create_database()
    apply_migrations(url, dirs)
    return Database(url)


class TestIssuer:
    """Issues ES256 access tokens shaped like the authentication service's, for tests."""

    __test__ = False  # not a pytest test class
    ISSUER = "http://test.aalai"
    AUDIENCE = "aalai-platform"

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        from .ids import new_ulid

        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.kid = "k_" + new_ulid().lower()

    def jwks(self) -> dict:
        import json

        from jwt.algorithms import ECAlgorithm

        jwk = json.loads(ECAlgorithm.to_jwk(self.private_key.public_key()))
        jwk.update({"kid": self.kid, "alg": "ES256", "use": "sig"})
        return {"keys": [jwk]}

    def token(self, sub: str, kind: str = "user", sid: str | None = "ses_test", scopes=(),
              ttl_s: int = 600, **claims) -> str:
        import time

        import jwt

        now = int(time.time())
        body = {"iss": self.ISSUER, "aud": self.AUDIENCE, "sub": sub, "iat": now,
                "exp": now + ttl_s, "aalai_kind": kind, "scope": " ".join(scopes)}
        if sid:
            body["sid"] = sid
        body.update(claims)
        return jwt.encode(body, self.private_key, algorithm="ES256", headers={"kid": self.kid})

    def verifier(self, kv):
        from .tokens import JwksCache, SessionRevocations, TokenVerifier

        return TokenVerifier(self.ISSUER, self.AUDIENCE, JwksCache(self.jwks), SessionRevocations(kv))


class CapturingPublisher:
    """Outbox publisher for tests: records events; ``fail_times`` makes the next calls fail."""

    def __init__(self, delay_s: float = 0.0):
        import threading

        self.events = []
        self.fail_times = 0
        self.delay_s = delay_s
        self._lock = threading.Lock()

    def __call__(self, events) -> None:
        import time

        from .errors import ServiceUnavailable

        if self.delay_s:
            time.sleep(self.delay_s)
        with self._lock:
            if self.fail_times > 0:
                self.fail_times -= 1
                raise ServiceUnavailable("upstream_unavailable", "events service down (test)")
            self.events.extend(events)
