# AALAI Platform — Phase 1 Foundation

Microservice platform providing AALAI identity, authentication, profiles, tenancy,
authorization, the data-blind Consent Manager, the end-to-end encrypted data vault,
universal access, notifications, events and audit.

- Design: `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`
- Plans: `documentation/plans/`
- Source specs: `documentation/source-specs/`
- API reference: `documentation/api/API.md`, with a Postman collection and environment for the dev
  stack. They are built from the code: `.venv/bin/python scripts/build_api_collection.py`, and
  `tests/test_api_collection.py` fails when they fall behind it.
  A change to `VERSION`, a route, a docstring or an access declaration needs that script run
  again: API.md and the collection carry the version.

## What the stack contains now

| Service | Port | What it does |
|---|---|---|
| gateway | 8100 | The one public address: routing, rate limits, CORS for the portal origins |
| identity | 8101 | AALAI IDs and DIDs, verified identifiers, devices, credentials and cards, applications and agents |
| authentication | 8102 | One-time codes, passkeys, TOTP and recovery, QR login, sessions, OpenID Connect provider |
| user-profile | 8103 | Account data and preferences, vault-section metadata, dependents and family delegates |
| events | 8111 | Event broker: services publish through their outbox, subscribers are sent to |
| audit | 8112 | Hash-chained, append-only audit log; personal fields kept apart, erasable |

The other Phase 1 services (business profiles, tenancy, authorization, consent, data vault,
universal access, notifications) are not built yet. Until notifications is, one-time codes are not
sent: outside prod they are read from the dev inbox (`POST /v1/auth/dev/inbox`).

## Development setup

```bash
/usr/bin/python3.10 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pip install -e shared/python/aalai_common -e services/events -e services/audit -e services/identity \
  -e services/authentication -e services/user-profile -e gateway -e tools/dev-console
.venv/bin/pytest            # unit + service tests
.venv/bin/pytest -m e2e     # cross-service tests (launch real processes)
```

Tests never touch the shared PostgreSQL or Redis servers: each session starts a throwaway
PostgreSQL 18 cluster (`initdb`, socket only; set `AALAI_PG_BIN` if the binaries are not in
`/usr/lib/postgresql/18/bin`) and the E2E tests a throwaway `redis-server`. The E2E tests run the
real service processes on ports 9100–9112 and 9199 (`shared/security/services.test.json`).

```bash
.venv/bin/pytest -m e2e -v      # all E2E tests
.venv/bin/pytest -m e2e -v -s   # also prints the measured sign-out times
```

The E2E tests need those ports free and can run while the dev stack (ports 81xx) is up. They go
through the gateway and cover: registration with a one-time code and its audit records, sign-out and
device revocation across services, QR login, one AALAI ID and DID in two applications, passkeys,
event delivery to the audit chain, and user-profile: the account that registration creates and its
edits, a guardian adding a minor, and a family delegate invited, accepted and removed.
`tests/test_service_boundaries.py` (part of the plain `pytest` run) fails if a service imports
another service's package.

## Running locally

```bash
scripts/dev.sh start            # keys, migrations, then events, audit, identity, authentication, user-profile, gateway
scripts/dev.sh status           # up/down per service
curl -s localhost:8100/readyz   # the gateway's view of every upstream
scripts/dev.sh stop             # stops only the processes dev.sh started
scripts/dev.sh restart audit    # any command takes service names
```

- Services, ports and start order: `scripts/services.conf` (ports must match
  `shared/security/services.json`).
- Databases: one per service, named `aalaipf_` plus the service name with hyphens as
  underscores (for example `aalaipf_user_profile`), on the local PostgreSQL socket
  (`/var/run/postgresql`); `scripts/migrate_all.py --env dev` creates missing ones and applies
  migrations. Nothing is ever dropped.
- Redis: `redis://127.0.0.1:6379/0`, keys under `aalai:<service>:`, `aalai:shared:` and
  `aalai:gateway:`.
- Keys: `var/keys/` (git-ignored), created by `scripts/gen_service_keys.py`; logs in
  `var/logs/`, PIDs in `var/run/`.
- Audit chain check: `.venv/bin/python scripts/verify_audit_chain.py --env dev` (exit 1 if the chain or a personal-field digest is wrong).
- Gateway options (JSON env values): `AALAI_GATEWAY_CORS_ORIGINS`, `AALAI_GATEWAY_EXTRA_ROUTES`.
  Rate limits, in requests a minute per client IP: `AALAI_GATEWAY_RATE_LIMIT_ALL` (every
  request, default 300) and `AALAI_GATEWAY_RATE_LIMIT_OTP` (paths under `/v1/auth/otp`,
  default 20). They can change outside prod only: prod refuses to start with either one changed.

## Dev console

A single web page for testing the platform while it is being built. It is a developer tool, not a
product app: it holds the dev service keys and calls services as any of them.

```bash
scripts/dev.sh start                              # the services it talks to
.venv/bin/python -m aalai_dev_console.main        # foreground; open http://127.0.0.1:3199
```

- Check the health of every service and the platform version.
- Create and fetch identities, look up and add identifiers, touch devices, link and resolve
  external ids, read DID documents, compute pseudonyms, and verify the audit chain.
- Send any raw request, choosing the target service and the caller to act as ("(no token)" to see
  a 401). Service tokens are never sent through the gateway.
- Register and sign in (one-time code, passkey, TOTP, recovery, QR); "MFA" and "My account" open
  once signed in.

It refuses to start with `AALAI_ENV=prod` or on a non-loopback `AALAI_HOST`, and answers only
requests addressed to a loopback name. `AALAI_PORT` and `AALAI_GATEWAY_URL` change the port and the
gateway it uses. Request and response bodies are never logged; history lives only in the page.
