"""SQL migration runner. Creates databases when missing; never drops anything."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import psycopg
from sqlalchemy.engine import make_url

COMMON_DIR = Path(__file__).parent / "sql"
_LOCK_KEY = 7212000


def _conninfo(url: str, database: str | None = None) -> str:
    u = make_url(url)
    parts = {"dbname": database or u.database}
    host = u.query.get("host") or u.host
    if host:
        parts["host"] = host
    port = u.query.get("port") or u.port
    if port:
        parts["port"] = str(port)
    if u.username:
        parts["user"] = u.username
    if u.password:
        parts["password"] = u.password
    return " ".join(f"{k}={v}" for k, v in parts.items())


def ensure_database(url: str) -> bool:
    """Create the database named in ``url`` if it does not exist. Returns True if created."""
    name = make_url(url).database
    with psycopg.connect(_conninfo(url, "postgres"), autocommit=True) as conn:
        exists = conn.execute("select 1 from pg_database where datname = %s", (name,)).fetchone()
        if exists:
            return False
        conn.execute(psycopg.sql.SQL("create database {}").format(psycopg.sql.Identifier(name)))
        return True


def _label(path: Path) -> str:
    return path.parent.name if path.name == "migrations" else path.name


def apply_migrations(url: str, dirs: list[Path]) -> list[str]:
    """Apply common SQL, then each dir's ``*.sql`` in filename order. Returns applied versions."""
    sources = [("common", COMMON_DIR)] + [(_label(Path(d)), Path(d)) for d in dirs]
    applied: list[str] = []
    with psycopg.connect(_conninfo(url), autocommit=True) as conn:
        conn.execute("select pg_advisory_lock(%s)", (_LOCK_KEY,))
        try:
            conn.execute("create table if not exists schema_migrations ("
                         " version text primary key, checksum text not null,"
                         " applied_at timestamptz not null default now())")
            done = dict(conn.execute("select version, checksum from schema_migrations").fetchall())
            for label, directory in sources:
                for f in sorted(directory.glob("*.sql")):
                    version = f"{label}:{f.stem}"
                    body = f.read_text()
                    checksum = hashlib.sha256(body.encode()).hexdigest()
                    if version in done:
                        if done[version] != checksum:
                            raise RuntimeError(f"checksum mismatch: {version}")
                        continue
                    with conn.transaction():
                        conn.execute(body)
                        conn.execute("insert into schema_migrations (version, checksum)"
                                     " values (%s, %s)", (version, checksum))
                    applied.append(version)
        finally:
            conn.execute("select pg_advisory_unlock(%s)", (_LOCK_KEY,))
    return applied


def main(argv: list[str] | None = None) -> None:
    from .config import ServiceSettings

    p = argparse.ArgumentParser(description="Apply an AALAI service's migrations")
    p.add_argument("--service", required=True)
    p.add_argument("--dir", required=True, type=Path)
    p.add_argument("--env", default="dev", choices=["dev", "test", "prod"])
    a = p.parse_args(argv)
    url = ServiceSettings(service_name=a.service, port=0, env=a.env).effective_database_url
    created = ensure_database(url)
    applied = apply_migrations(url, [a.dir])
    print(f"{a.service}: {'created, ' if created else ''}{len(applied)} migration(s) applied")


if __name__ == "__main__":
    main()
