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


def fresh_database(pg: TempPostgres, dirs: list[Path]) -> Database:
    """A brand-new, migrated database in the throwaway cluster."""
    url = pg.create_database()
    apply_migrations(url, dirs)
    return Database(url)
