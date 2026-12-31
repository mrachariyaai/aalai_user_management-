# AALAI Platform — Phase 1 Foundation

Microservice platform providing AALAI identity, authentication, profiles, tenancy,
authorization, the data-blind Consent Manager, the end-to-end encrypted data vault,
universal access, notifications, events and audit.

- Design: `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`
- Plans: `documentation/plans/`
- Source specs: `documentation/source-specs/`

## Development setup

```bash
/usr/bin/python3.10 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pip install -e shared/python/aalai_common -e services/events -e services/audit -e gateway
.venv/bin/pytest            # unit + service tests
.venv/bin/pytest -m e2e     # cross-service tests (launch real processes)
```

Tests never touch the shared PostgreSQL or Redis servers: each session starts a throwaway
PostgreSQL 18 cluster (`initdb`, socket only; set `AALAI_PG_BIN` if the binaries are not in
`/usr/lib/postgresql/18/bin`) and the E2E tests a throwaway `redis-server`. The E2E tests run the
real service processes on ports 9100–9112 and 9199 (`shared/security/services.test.json`).

## Running locally

```bash
scripts/dev.sh start            # keys, migrations, then events, audit and gateway
scripts/dev.sh status           # up/down per service
curl -s localhost:8100/readyz   # the gateway's view of every upstream
scripts/dev.sh stop             # stops only the processes dev.sh started
scripts/dev.sh restart audit    # any command takes service names
```

- Services, ports and start order: `scripts/services.conf` (ports must match
  `shared/security/services.json`).
- Databases: one per service, `aalaipf_<service>` on the local PostgreSQL socket
  (`/var/run/postgresql`); `scripts/migrate_all.py --env dev` creates missing ones and applies
  migrations. Nothing is ever dropped.
- Redis: `redis://127.0.0.1:6379/0`, keys under `aalai:<service>:`, `aalai:shared:` and
  `aalai:gateway:`.
- Keys: `var/keys/` (git-ignored), created by `scripts/gen_service_keys.py`; logs in
  `var/logs/`, PIDs in `var/run/`.
- Audit chain check: `.venv/bin/python scripts/verify_audit_chain.py --env dev` (exit 1 if the chain or a personal-field digest is wrong).
- Gateway options (JSON env values): `AALAI_GATEWAY_CORS_ORIGINS`, `AALAI_GATEWAY_EXTRA_ROUTES`.
