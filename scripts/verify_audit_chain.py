#!/usr/bin/env python3
"""Verify the audit log: the hash chain and the personal-field digests.

Prints the result as JSON; exits 1 if either check fails.
"""
from __future__ import annotations

import argparse
import json
import sys

from aalai_audit.chain import verify_chain, verify_personal
from aalai_common.config import ServiceSettings
from aalai_common.db import Database


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", choices=["dev", "test", "prod"], default="dev")
    parser.add_argument("--database-url", help="override the audit database URL")
    parser.add_argument("--start-seq", type=int, default=1)
    args = parser.parse_args(argv)
    url = args.database_url or ServiceSettings(service_name="audit", port=0, env=args.env).effective_database_url
    db = Database(url, pool_size=1)
    try:
        with db.transaction() as conn:
            ok, checked, first_bad = verify_chain(conn, args.start_seq)
            personal_ok, personal_checked, personal_first_bad = verify_personal(conn)
    finally:
        db.dispose()
    print(json.dumps({"ok": ok, "checked": checked, "first_bad_seq": first_bad, "personal_ok": personal_ok,
                      "personal_checked": personal_checked, "personal_first_bad_seq": personal_first_bad}))
    return 0 if ok and personal_ok else 1


if __name__ == "__main__":
    sys.exit(main())
