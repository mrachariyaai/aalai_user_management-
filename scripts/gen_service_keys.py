#!/usr/bin/env python3
"""Generate missing per-service ES256 keys and the public service key registry."""
import argparse
import json
from pathlib import Path

from aalai_common.config import REPO_ROOT
from aalai_common.service_auth import generate_service_keys

SERVICE_FILES = [REPO_ROOT / "shared/security/services.json", REPO_ROOT / "shared/security/services.test.json"]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--keys-dir", type=Path, default=REPO_ROOT / "var" / "keys")
    a = p.parse_args()
    names = sorted({n for f in SERVICE_FILES for n in json.loads(f.read_text())})
    path = generate_service_keys(names, a.keys_dir)
    print(f"service keys ready for {len(names)} services; registry: {path}")


if __name__ == "__main__":
    main()
