#!/usr/bin/env python3
"""Create (if missing) and migrate the database of every service in scripts/services.conf.

Services without a ``MIGRATIONS_DIR`` (the gateway) have no database and are skipped. Databases
are only ever created, never dropped.
"""
from __future__ import annotations

import argparse
import importlib
import sys

from sqlalchemy.engine import make_url

from aalai_common.config import REPO_ROOT, ServiceSettings
from aalai_common.migrate import apply_migrations, ensure_database

CONF = REPO_ROOT / "scripts" / "services.conf"
DEFAULT_TEMPLATE = "postgresql+psycopg:///{db}?host=/var/run/postgresql"


def services() -> list[tuple[str, int, str]]:
    out = []
    for line in CONF.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, port, module = line.strip().split("|")
            out.append((name, int(port), module))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", choices=["dev", "test", "prod"], default="dev")
    parser.add_argument("--url-template", default=DEFAULT_TEMPLATE,
                        help="database URL with a {db} placeholder (default: local socket)")
    args = parser.parse_args(argv)
    for name, _port, module in services():
        package = importlib.import_module(module.split(".")[0])
        migrations = getattr(package, "MIGRATIONS_DIR", None)
        if migrations is None:
            continue
        db = ServiceSettings(service_name=name, port=0, env=args.env).db_name
        url = args.url_template.format(db=db)
        created = ensure_database(url)
        apply_migrations(url, [migrations])
        print(f"{name}: {make_url(url).database} {'created and ' if created else ''}migrated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
