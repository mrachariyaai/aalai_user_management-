# AALAI Platform, Plan 1: Foundation (service framework, gateway, events, audit)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps
> use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A running skeleton of the microservice platform. It has:
- a shared service framework (`aalai_common`);
- the API gateway;
- the `events` service (broker);
- the `audit` service (hash-chained log);
- one-command local start.

It must prove the core guarantee end to end: a change in any service produces its audit
record atomically, and that record reaches a verifiable audit chain.

**Architecture:** Every service is a FastAPI app built with `aalai_common.app.create_service`.
Each service has:
- **its own database** (`aalaipf_<service>`) and SQL migrations;
- a **transactional outbox**, relayed to the `events` service.

`events` stores the events and delivers them to subscribers over signed internal HTTP.
`audit` subscribes to `audit.recorded` and appends to a hash chain. The gateway is the
only public entry point.

**Tech Stack:** Python 3.10, FastAPI, Uvicorn, SQLAlchemy 2.0 Core + psycopg 3,
PostgreSQL 18, Redis 5+, PyJWT[crypto] + cryptography (ES256), httpx, pydantic 2 +
pydantic-settings, prometheus-client, pytest.

**Spec:** `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`
(§3, §5, §10 and §12 apply to this plan).

## Global Constraints

- Python **3.10**. A single dev venv lives at `aalai-platform/.venv`, created with
  `/usr/bin/python3.10 -m venv .venv`.
- Databases are named **`aalaipf_<service>`** (dev) and **`aalaipf_<service>_test`**
  (tests), on the socket `host=/var/run/postgresql`, user `ram`. Never touch databases
  without the `aalaipf_` prefix: about 50 other `aalai*` databases exist on this server.
- **Ports:**
  - dev: gateway **8100**, services **8101–8112** in the order identity, authentication,
    user-profile, business-profile, tenancy, authorization, consent, data-vault,
    universal-access, notifications, events, audit;
  - E2E tests: the same order on **9100–9112**;
  - never 3007–3009, 3030, 5000, 5050, 6060 or 27018.
- Public paths are under **`/v1`**. Internal paths are under **`/internal/v1`**, and the
  gateway never forwards them.
- Error envelope everywhere: `{"error": {"code": str, "message": str, "details": object,
  "request_id": str}}`.
- Events are **CloudEvents 1.0**. Event and audit payloads never contain personal values.
- Service JWTs are **ES256**, with a **60 s** lifetime, `iss` = caller service name and
  `aud` = target service name.
- IDs are a 3-letter prefix plus a ULID: `usr_`, `biz_`, `agt_`, `app_`, `ten_`, `evt_`,
  `aud_`, `sub_`, and so on.
- Branding: AALAI only. No vendor names in user-facing strings.
- Commits are made in the new `aalai-platform` git repo only, never pushed, and end with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **The events service is down for minutes.** The outbox must hold everything, then drain
   in order with no loss and no duplicates. Pinned in Task 6
   (`test_relay_keeps_rows_until_publish_succeeds`) and Task 8
   (`test_publish_is_idempotent_on_event_id`).
2. **Concurrent audit ingestion.** Parallel deliveries must not fork the hash chain.
   Pinned in Task 9 (`test_concurrent_ingest_keeps_chain_valid`).
3. **Forged or misdirected service tokens.** Expired, wrong-audience or unregistered-issuer
   tokens are rejected. Pinned in Task 4.
4. **Clients spoofing internals through the gateway.** `/internal/...` paths and
   client-sent `X-AALAI-Service-*` or `X-AALAI-Internal-*` headers are blocked or
   stripped. Pinned in Task 10.
5. **Malformed or huge requests.** Non-JSON bodies, bad UTF-8, and bodies over 10 MB get
   clean JSON errors (400/413/422), never a 500 or a stack trace. Pinned in Task 7 and
   Task 10.

---

## File structure

```
aalai-platform/
├── .gitignore  README.md  pytest.ini  requirements-dev.txt
├── documentation/{design,plans,source-specs}/
├── shared/
│   ├── python/aalai_common/pyproject.toml
│   ├── python/aalai_common/aalai_common/
│   │   ├── __init__.py
│   │   ├── config.py        # ServiceSettings, ServiceDirectory
│   │   ├── ids.py           # new_ulid, new_id, is_valid_id
│   │   ├── errors.py        # AalaiError family + install_error_handlers
│   │   ├── kv.py            # KV protocol, RedisKV, MemoryKV
│   │   ├── db.py            # Database (transactions, tenant/platform scope)
│   │   ├── migrate.py       # ensure/drop database, apply_migrations, CLI
│   │   ├── sql/0000_common.sql   # event_outbox, event_inbox
│   │   ├── service_auth.py  # key generation, registry, signer, verifier, require_service
│   │   ├── http.py          # ServiceClient (signed, timeouts, retries)
│   │   ├── tokens.py        # Principal, TokenVerifier, JwksCache, SessionRevocations
│   │   ├── events.py        # CloudEvent, make_event, type_matches, EventsPublisher, subscriber_router
│   │   ├── outbox.py        # write_event, OutboxRelay, BackgroundLoop
│   │   ├── audit.py         # AuditRecord, audit_event, PII guard
│   │   ├── context.py       # RequestContext, RequestContextMiddleware
│   │   ├── uow.py           # unit_of_work / UoW (emit, audit)
│   │   ├── access.py        # AccessClass, access(), AuthzClient, unclassified_routes
│   │   ├── audit_middleware.py  # RequestAuditMiddleware
│   │   ├── observability.py # JSON logging, metrics router
│   │   ├── app.py           # create_service
│   │   └── testing.py       # fresh_database, test keys/tokens, CapturingPublisher
│   ├── security/services.json        # dev service directory
│   └── security/services.test.json   # E2E service directory (ports 9100–9112)
├── services/events/{pyproject.toml, migrations/0001_events.sql, aalai_events/, tests/}
├── services/audit/{pyproject.toml, migrations/0001_audit.sql, aalai_audit/, tests/}
├── gateway/{pyproject.toml, aalai_gateway/, tests/}
├── scripts/{dev.sh, services.conf, gen_service_keys.py, migrate_all.py, verify_audit_chain.py}
├── tests/e2e/{conftest.py, probe_service.py, test_audit_pipeline.py}
└── .github/workflows/ci.yml
```

`var/` (keys, logs, PIDs, object store) is git-ignored.

---

### Task 1: Repository bootstrap

**Files:**
- Create: `.gitignore`, `README.md`, `pytest.ini`, `requirements-dev.txt`,
  `shared/python/aalai_common/pyproject.toml`,
  `shared/python/aalai_common/aalai_common/__init__.py`,
  `documentation/source-specs/{phase-1-platform-foundation,master-implementation-plan,master-features-list,persistent-intelligence}.md`
- Test: `tests/test_repo_smoke.py`

**Interfaces:**
- Produces:
  - `pytest.ini` with `--import-mode=importlib` and testpaths `shared services gateway
    tests`, and the marker `e2e` (deselected by default with `-m "not e2e"`);
  - `aalai_common.__version__ = "0.1.0"`.

- [ ] **Step 1:** `git init` in `aalai-platform/`. Write `.gitignore` covering `.venv/`,
  `var/`, `__pycache__/`, `node_modules/`, `*.pem`, `.env`, `dist/` and
  `.pytest_cache/`.
- [ ] **Step 2:** Create the venv. Write `requirements-dev.txt`, which pins minimum
  versions of: fastapi, uvicorn[standard], sqlalchemy>=2.0, psycopg[binary]>=3.2,
  pydantic>=2.7, pydantic-settings, pyjwt[crypto]>=2.8, cryptography, redis>=5, httpx,
  prometheus-client, pytest. Install it, then install `aalai_common` with `pip install -e`.
- [ ] **Step 3:** Write `tests/test_repo_smoke.py::test_common_importable`, asserting
  `aalai_common.__version__ == "0.1.0"`.
- [ ] **Step 4:** Run `.venv/bin/pytest tests/test_repo_smoke.py -v`. Expected: PASS.
- [ ] **Step 5:** Copy the four source specs the product owner supplied into
  `documentation/source-specs/`, verbatim from the conversation. Commit them with the
  design and this plan: `chore: bootstrap aalai-platform repo, specs, design, plan 1`.

### Task 2: IDs, errors, settings, KV

**Files:**
- Create: `aalai_common/{ids,errors,config,kv}.py`
- Test: `shared/python/aalai_common/tests/test_basics.py`

**Interfaces:**
- Produces:
  - `new_ulid() -> str` (26 chars, Crockford base32, time-ordered);
  - `new_id(prefix: str) -> str` (prefix: 3 lowercase letters, else `ValueError`);
  - `is_valid_id(value: str, prefix: str | None = None) -> bool`.
  - `class AalaiError(Exception)` with `(code: str, message: str, status: int = 400,
    details: dict | None = None)`. Subclasses `ValidationFailed(422)`,
    `Unauthorized(401)`, `Forbidden(403)`, `NotFound(404)`, `Conflict(409)`,
    `PayloadTooLarge(413)`, `RateLimited(429)` and `ServiceUnavailable(503)`, each with a
    default code.
  - `install_error_handlers(app: FastAPI) -> None`: maps `AalaiError`,
    `RequestValidationError` (to `validation_failed`, 422) and any other exception (to
    `internal_error`, 500, with no traceback in the body). It reads the request ID from
    `request.state.ctx`, or falls back to `-`.
  - `class ServiceSettings(BaseSettings)`, env prefix `AALAI_`. Fields:
    `service_name: str`, `env: Literal["dev","test","prod"] = "dev"`,
    `host = "127.0.0.1"`, `port: int`, `database_url: str | None = None`,
    `redis_url = "redis://127.0.0.1:6379/0"`, `keys_dir: Path = <repo>/var/keys`,
    `services_file: Path = <repo>/shared/security/services.json`,
    `auth_issuer = "http://127.0.0.1:8100"`, `outbox_interval_s: float = 1.0`.
    `effective_database_url` is `postgresql+psycopg:///aalaipf_<service_name with - → _>`
    with `?host=/var/run/postgresql`, plus a `_test` suffix when `env == "test"`.
  - `class ServiceDirectory`: `load(path) -> ServiceDirectory`, `url(name: str) -> str`
    (unknown names raise `KeyError`), `names() -> list[str]`.
  - `class KV(Protocol)`: `get(key) -> str | None`, `set(key, value, ttl_s: int |
    None = None)`, `setnx(key, value, ttl_s) -> bool`, `incr(key, ttl_s: int | None =
    None) -> int`, `delete(key)`. Implemented by `RedisKV(url, prefix: str)` and
    `MemoryKV()`, which honours TTL against a monotonic clock.

- [ ] **Step 1: Write failing tests**:
  - `test_new_id_format`: matches the regex `^usr_[0-9A-HJKMNP-TV-Z]{26}$`;
  - `test_new_id_rejects_bad_prefix`: `"USR"`, `"us"` and `"user"` raise `ValueError`;
  - `test_ulid_time_ordered`: 1000 IDs, generated with a sleep of 1 ms, sorted equal
    generated;
  - `test_error_envelope`: an app that raises `NotFound("thing_missing", "No thing")`
    returns 404 with `body["error"]["code"] == "thing_missing"`;
  - `test_unhandled_error_hides_details`: `RuntimeError("secret")` gives a 500, and
    `"secret"` is not in the body;
  - `test_settings_derives_test_database`: `ServiceSettings(service_name="data-vault",
    port=1, env="test").effective_database_url` ends with `/aalaipf_data_vault_test?host=/var/run/postgresql`;
  - `test_memory_kv_ttl_and_setnx`;
  - `test_redis_kv_roundtrip`: uses prefix `aalaipf:test:` and cleans up.
- [ ] **Step 2:** Run `.venv/bin/pytest shared/python/aalai_common/tests/test_basics.py -v`.
  Expected: FAIL (ImportError).
- [ ] **Step 3:** Implement the interfaces above.
- [ ] **Step 4:** Re-run. Expected: PASS.
- [ ] **Step 5:** Commit `feat(common): ids, errors, settings, kv`.

### Task 3: Database, migrations runner, common SQL

**Files:**
- Create: `aalai_common/{db,migrate}.py`, `aalai_common/sql/0000_common.sql`,
  `aalai_common/testing.py` (only `fresh_database` in this task)
- Test: `shared/python/aalai_common/tests/test_db.py`

**Interfaces:**
- Produces:
  - `class Database(url: str)`:
    - `.transaction(*, tenant_id: str | None = None, platform_scope: bool = False) ->
      ContextManager[Connection]`. It runs `select set_config('app.tenant_id', :t,
      true)` and/or `set_config('app.platform_scope','on', true)`.
    - `.ping() -> bool`
    - `.dispose()`
  - `ensure_database(url) -> bool` returns True if it created the database.
  - `drop_database(url)` raises `ValueError` unless the database name matches
    `^aalaipf_[a-z0-9_]+_test$`.
  - `apply_migrations(url, dirs: list[Path]) -> list[str]`:
    - applies `*.sql` in filename order;
    - records `(version text pk, checksum text, applied_at)` in `schema_migrations`, with
      version = `<dir label>:<file stem>`;
    - each file runs in its own transaction;
    - raises `RuntimeError("checksum mismatch: <version>")` if an applied file changed;
    - always applies `aalai_common/sql` first, under the label `common`.
  - CLI `python -m aalai_common.migrate --service <name> --dir <path> [--env test]`.
  - `testing.fresh_database(url, dirs) -> Database`: drop, ensure, then migrate.
  - The SQL in `0000_common.sql`:
    - `event_outbox(seq bigserial pk, id text unique not null, type text not null,
      source text not null, subject text, tenant_id text, time timestamptz not null,
      data jsonb not null, published_at timestamptz, attempts int not null default 0,
      last_error text)`, with a partial index on `seq` where `published_at is null`;
    - `event_inbox(event_id text, handler text, processed_at timestamptz default now(),
      primary key(event_id, handler))`.

- [ ] **Step 1: Write failing tests**, using `aalaipf_common_test`:
  - `test_migrations_apply_once`: the second run returns `[]`;
  - `test_checksum_mismatch_detected`: uses a temp dir;
  - `test_drop_refuses_foreign_database`: `drop_database("…/aalai_medical…")` raises
    `ValueError`;
  - `test_tenant_scope_sets_setting`: inside `transaction(tenant_id="ten_X")`,
    `current_setting('app.tenant_id', true) == "ten_X"`, and it is empty in the next
    transaction;
  - `test_forced_rls_blocks_without_tenant`: a temp migration creates a table with RLS
    enabled and FORCED and the policy `tenant_id = current_setting('app.tenant_id',
    true)`. It inserts rows for tenants A and B. Expected: no tenant → 0 rows; A → only
    A's rows; inserting a B row while scoped to A → error.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit `feat(common): database, migrations, forced RLS helper`.

### Task 4: Service identity: keys, signer, verifier, client

**Files:**
- Create: `aalai_common/{service_auth,http}.py`, `scripts/gen_service_keys.py`,
  `shared/security/services.json`, `shared/security/services.test.json`
- Test: `shared/python/aalai_common/tests/test_service_auth.py`

**Interfaces:**
- Produces:
  - `generate_service_keys(names: list[str], keys_dir: Path) -> Path` writes
    `keys_dir/services/<name>.key.pem` (P-256, mode 0600) and
    `keys_dir/service-registry.json` (`{name: public JWK}`). It does not overwrite
    existing keys.
  - `ServiceKeyRegistry.load(path)`, `.public_key(name) -> EllipticCurvePublicKey`
    (raises `Unauthorized("unknown_service")`).
  - `ServiceSigner(name: str, keys_dir: Path)`: `.token(audience: str) -> str`, with
    claims `iss, aud, iat, exp=iat+60, jti`.
  - `ServiceVerifier(self_name: str, registry)`: `.verify(token) -> str` (the caller
    name). It allows 5 s leeway.
  - `require_service(*allowed: str) -> Depends`: reads `Authorization: Bearer`, verifies
    it, checks the caller is in `allowed` (empty means any registered service), and
    returns the caller.
  - `ServiceClient(target: str, signer: ServiceSigner, directory: ServiceDirectory,
    timeout_s: float = 3.0, retries: int = 2)`: `.request(method, path, json=None,
    ctx=None) -> dict | None`, with `.get/.post/.put/.delete`. It:
    - retries only on connection errors and 502/503/504, and only for GET, PUT and DELETE;
    - forwards the error envelope from the upstream as an `AalaiError` with the same
      status and code;
    - raises `ServiceUnavailable("upstream_unavailable")` on connection failure;
    - sends `X-Request-ID` and `traceparent` from `ctx`.
  - `services.json`: the 13 names, mapped to `http://127.0.0.1:81xx` per Global
    Constraints. `services.test.json`: the same names on `91xx`, plus `"probe":
    "http://127.0.0.1:9199"`.
  - `scripts/gen_service_keys.py [--keys-dir]`: generates keys for every name in the
    services file(s).

- [ ] **Step 1: Write failing tests**:
  - `test_token_roundtrip`;
  - `test_wrong_audience_rejected`;
  - `test_expired_rejected`: freeze the time 70 s ahead;
  - `test_unknown_issuer_rejected`;
  - `test_require_service_allowlist`: `events` is allowed, `audit` gets 403;
  - `test_client_retries_get_not_post`: uses an `httpx.MockTransport` that counts calls;
  - `test_client_maps_upstream_error`.
- [ ] **Step 2–4:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 5:** Commit `feat(common): signed service-to-service calls`.

### Task 5: User token verification

**Files:**
- Create: `aalai_common/tokens.py`. Extend `testing.py`.
- Test: `shared/python/aalai_common/tests/test_tokens.py`

**Interfaces:**
- Produces:
  - `class Principal(BaseModel)`: `sub: str`, `kind: Literal["user","agent","application"]`,
    `sid: str | None`, `client_id: str | None`, `scopes: list[str] = []`,
    `act: str | None = None` (acting on behalf of), `amr: list[str] = []`.
  - `class JwksCache(fetch: Callable[[], dict], ttl_s: int = 300)`: `.key(kid) ->
    public key`. On an unknown kid it refetches once.
  - `class TokenVerifier(issuer: str, audience: str, jwks: JwksCache, revocations:
    SessionRevocations)`: `.verify(token) -> Principal`. It requires ES256, `iss`,
    `aud`, `exp` and `sub`. A revoked `sid` raises `Unauthorized("session_revoked")`.
  - `class SessionRevocations(kv: KV)`: `.revoke(sid, ttl_s=900)`, `.is_revoked(sid) ->
    bool`. The key is `auth:rev:sid:<sid>`.
  - In `testing`:
    - `TestIssuer()` makes a key pair; its `.jwks()` returns a dict;
    - `.token(sub, kind="user", sid="ses_test", scopes=(), ttl_s=600, **claims) -> str`;
    - `.verifier(kv) -> TokenVerifier`, with issuer `"http://test.aalai"` and audience
      `"aalai-platform"`.

- [ ] **Step 1: Write failing tests**:
  - `test_valid_token_gives_principal`;
  - `test_hs256_token_rejected` (algorithm confusion);
  - `test_revoked_session_rejected`;
  - `test_unknown_kid_triggers_single_refetch`;
  - `test_missing_sub_rejected`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(common): user token verification and session revocation`.

### Task 6: Events model, outbox relay, unit of work, audit records

**Files:**
- Create: `aalai_common/{events,outbox,audit,context,uow}.py`
- Test: `shared/python/aalai_common/tests/test_outbox.py`, `test_audit_record.py`

**Interfaces:**
- Produces:
  - `class CloudEvent(BaseModel)`: `specversion="1.0"`, `id`, `source`, `type`,
    `subject: str | None`, `time: datetime`, `tenantid: str | None`,
    `datacontenttype="application/json"`, `data: dict`.
  - `make_event(source, type, data, subject=None, tenant_id=None) -> CloudEvent` (id via
    `new_id("evt")`).
  - `type_matches(pattern: str, type: str) -> bool`: an exact match, `"x.*"` (matches
    anything under `x.`), or `"*"`.
  - `write_event(conn, event: CloudEvent) -> None` inserts into `event_outbox`.
  - `OutboxRelay(db: Database, publish: Callable[[list[CloudEvent]], None], batch: int =
    100)`: `.run_once() -> int`. It:
    - selects unpublished rows by `seq` with `FOR UPDATE SKIP LOCKED`;
    - calls `publish` once per batch;
    - on success sets `published_at`;
    - on an exception increments `attempts`, sets `last_error`, and leaves the rows
      unpublished.
  - `BackgroundLoop(name: str, fn: Callable[[], object], interval_s: float)`:
    `.start()` / `.stop(timeout_s=5)`. Runs in a daemon thread. An exception is logged
    and the loop continues.
  - `class RequestContext`: `request_id: str`, `trace_id: str`, `principal: Principal |
    None`, `tenant_id: str | None`, `ip: str | None`, `user_agent: str | None`,
    `service: str`, and `audited: bool = False`.
  - `class AuditRecord(BaseModel)`:
    - identity of the event: `id = new_id("aud")`, `occurred_at`, `source_service`;
    - who: `actor_id: str | None`, `actor_type: Literal["user","agent","application",
      "service","anonymous"]`, `on_behalf_of: str | None`;
    - what: `tenant_id: str | None`, `action: str`, `resource_type: str | None`,
      `resource_id: str | None`, `result: Literal["success","denied","error"]`,
      `reason: str | None`;
    - request: `request_id`, `trace_id`, `ip`, `user_agent`;
    - `subject_pseudonym: str | None`, `details: dict = {}`.

    A validator rejects (with `ValueError`) any `details` key, at any depth, whose name
    matches `PII_KEYS = {"email","mobile","phone","name","first_name","last_name","dob",
    "date_of_birth","address","otp","password","token","secret"}`, case-insensitively.
  - `testing.CapturingPublisher()` is a callable that appends published events to
    `.events: list[CloudEvent]`. Setting `.fail_times = n` makes the next n calls raise
    `ServiceUnavailable`.
  - `audit_event(record: AuditRecord) -> CloudEvent`, with type `"audit.recorded"`,
    source = `record.source_service`, and data = `record.model_dump(mode="json")`.
  - `unit_of_work(db: Database, ctx: RequestContext, *, tenant_id: str | None = None,
    platform_scope: bool = False) -> ContextManager[UoW]`:
    - `UoW.conn`;
    - `UoW.emit(type, data, subject=None, tenant_id=None)`;
    - `UoW.audit(action, *, resource_type=None, resource_id=None, result="success",
      reason=None, details=None, subject_pseudonym=None)` builds an `AuditRecord` from
      `ctx` and writes `audit_event` to the outbox;
    - on a successful commit, sets `ctx.audited = True` if `audit()` was called.

- [ ] **Step 1: Write failing tests**:
  - `test_relay_publishes_in_order`;
  - `test_relay_keeps_rows_until_publish_succeeds`: the publisher raises twice, then
    succeeds. `attempts == 2`, everything is published, and the order is kept;
  - `test_two_relays_do_not_double_publish`: two threads, each event is published once;
  - `test_uow_rollback_discards_events_and_audit`;
  - `test_uow_sets_audited_on_commit_only`;
  - `test_audit_rejects_pii_keys`: `details={"user": {"Email": "x"}}` raises;
  - `test_type_matches`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(common): outbox relay, unit of work, audit records`.

### Task 7: Access classes, request audit middleware, service app factory

**Files:**
- Create: `aalai_common/{access,audit_middleware,observability,app}.py`. Extend
  `events.py` with `EventsPublisher` and `subscriber_router`.
- Test: `shared/python/aalai_common/tests/test_app.py`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `class AccessClass(str, Enum)`: `PUBLIC`, `SELF`, `TENANT`, `CONSENT`, `PLATFORM`,
    `INTERNAL`.
  - `class Decision(BaseModel)`: `allow: bool`, `reason: str`.
  - `class AuthzClient(Protocol)`: `check(principal: Principal, permission: str,
    tenant_id: str | None, resource: dict | None = None) -> Decision`. Implemented by:
    - `StaticAuthz(rules: dict[tuple[str, str | None], set[str]])`, keyed by (sub,
      tenant), for tests;
    - `ServiceAuthz(client: ServiceClient, kv: KV, ttl_s=30)`, which POSTs
      `/internal/v1/decide`, caches allow/deny, and **fails closed** on
      `ServiceUnavailable` (`Decision(False, "authz_unavailable")`).
  - `access(cls: AccessClass, permission: str | None = None) -> Depends[RequestContext]`:
    - `PUBLIC`: no auth.
    - `SELF` and `CONSENT`: needs a bearer token, verified with `app.state.verifier`.
    - `TENANT`: needs a token, plus the `X-AALAI-Tenant` header (a valid `ten_` ID),
      plus an authz `check(permission, tenant)` that allows. It sets `ctx.tenant_id`.
    - `PLATFORM`: needs a token plus `check(permission, None)`.
    - `INTERNAL`: `require_service()`.

    Failures: no token → 401 `unauthenticated`; deny → 403 `forbidden`, and the
    middleware audits the denial.
  - `unclassified_routes(app: FastAPI) -> list[str]` lists `"METHOD path"` for every
    APIRoute without exactly one `access()` dependency, excluding `/healthz`, `/readyz`,
    `/metrics`, `/openapi.json`, `/docs` and `/docs/oauth2-redirect`. It also adds
    `x-aalai-access` to each operation in the OpenAPI schema.
  - `RequestContextMiddleware`: reads or generates `X-Request-ID` and `traceparent`,
    builds `RequestContext` into `request.state.ctx`, and echoes `X-Request-ID` on the
    response.
  - `RequestAuditMiddleware(service_name, db)`. For POST, PUT, PATCH and DELETE, and for
    every path starting with `/v1/auth` or `/v1/oauth`, after the response, **if
    `ctx.audited` is False**, it writes in its own transaction an audit record with:
    - action `"http.<METHOD> <route template>"`;
    - result `success` (<400), `denied` (401/403), `error` (otherwise), and the reason
      as the error code.
  - `configure_logging(service_name, level="INFO")`: JSON lines with `ts, level,
    service, request_id, msg`.
  - `metrics_router() -> APIRouter` (`/metrics`), with the histogram
    `aalai_http_request_duration_seconds{service,method,route,status}`.
  - `EventsPublisher(client: ServiceClient)`: `__call__(events)` posts
    `/internal/v1/events:publish` with `{"events": [...]}`.
  - `subscriber_router(handlers: dict[str, Callable[[Connection, CloudEvent], None]]) ->
    APIRouter`:
    - `POST /internal/v1/events` (INTERNAL, from `events` only) takes `{"event":
      CloudEvent}`;
    - for each handler whose pattern matches, it inserts `event_inbox(event_id, handler)`
      `ON CONFLICT DO NOTHING`, and runs the handler in the **same** transaction only if
      the row was new;
    - returns `{"handled": [...]}`.
  - `create_service(settings, *, title, routers=(), event_handlers=None,
    subscriptions=(), background=(), publisher=None, verifier=None, authz=None,
    kv=None) -> FastAPI`. It wires:
    - the error handlers, both middlewares, metrics, `/healthz` (always
      `{"status":"ok"}`) and `/readyz` (DB ping + KV ping, 503 on failure);
    - `app.state.{settings, db, kv, directory, signer, verifier, authz}`;
    - on startup, an `OutboxRelay` `BackgroundLoop` (with `publisher` defaulting to an
      `EventsPublisher` to `events`);
    - a subscription registration loop that PUTs
      `/internal/v1/subscriptions/{service_name}` with `{"event_types": subscriptions}`
      and retries every 2 s until it succeeds;
    - the `background` loops;
    - on shutdown, stopping all loops.
  - Body limit: a request whose `Content-Length` is over 10 MB → 413
    `payload_too_large`.

- [ ] **Step 1: Write failing tests**, with a sample app built from `create_service`,
  test settings, `TestIssuer`, `StaticAuthz`, `MemoryKV` and `CapturingPublisher`:
  - `test_unclassified_route_detected`;
  - `test_public_self_tenant_platform_enforcement` (a table of cases);
  - `test_tenant_requires_header_and_permission`;
  - `test_authz_outage_fails_closed`;
  - `test_mutation_without_handler_audit_is_audited_by_middleware`;
  - `test_handler_audit_not_duplicated`;
  - `test_denied_request_is_audited_as_denied`;
  - `test_malformed_json_returns_422_envelope`;
  - `test_oversized_body_413`;
  - `test_subscriber_is_idempotent`: the same event is delivered twice, and the handler
    runs once;
  - `test_readyz_reports_db_down`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(common): access classes, request audit, service factory`.

### Task 8: Events service (PF-11 core)

**Files:**
- Create: `services/events/pyproject.toml`, `services/events/migrations/0001_events.sql`,
  `services/events/aalai_events/{__init__,main,repo,internal_api,delivery}.py`
- Test: `services/events/tests/test_events_service.py`

**Interfaces:**
- Consumes: `create_service`, `require_service`, `ServiceClient`, `CloudEvent`,
  `type_matches`.
- Produces:
  - Tables:
    - `events(id text pk, type, source, subject, tenant_id, time timestamptz, data
      jsonb, received_at timestamptz default now())`;
    - `subscriptions(subscriber text pk, event_types text[] not null, updated_at)`;
    - `deliveries(event_id text, subscriber text, status text check in
      ('pending','delivered','dead'), attempts int default 0, next_attempt_at
      timestamptz, last_error text, delivered_at timestamptz, primary key(event_id,
      subscriber))`.
  - `POST /internal/v1/events:publish` (INTERNAL, any registered service) takes
    `{"events": [CloudEvent]}` and returns `{"accepted": n, "duplicates": m}`. It inserts
    events `ON CONFLICT DO NOTHING`, and creates `pending` deliveries for each matching
    subscription, for new events only.
  - `PUT /internal/v1/subscriptions/{subscriber}` (INTERNAL; the caller must equal
    `subscriber`) takes `{"event_types": [str]}`. It upserts.
  - `Deliverer(db, signer, directory).run_once(limit=50) -> int`:
    - takes due pending deliveries with `FOR UPDATE SKIP LOCKED`;
    - POSTs `{"event": ...}` to `<subscriber url>/internal/v1/events`;
    - on 2xx marks the delivery `delivered`;
    - otherwise sets `attempts += 1` and
      `next_attempt_at = now() + min(2**attempts, 600) s`;
    - on the 8th failure marks it `dead` and emits an audit record (action
      `events.dead_lettered`) through its own outbox.

    It runs as a `BackgroundLoop` every 0.5 s.
  - Its own outbox publisher stores events **locally**: it calls the same insert used by
    publish, with no HTTP.
  - `python -m aalai_events.main` runs uvicorn on the port from `services.json`.

- [ ] **Step 1: Write failing tests**:
  - `test_publish_is_idempotent_on_event_id`;
  - `test_publish_creates_deliveries_for_matching_subscriptions_only`: `audit.*` matches
    and `consent.*` doesn't;
  - `test_subscription_put_requires_same_caller`;
  - `test_delivery_success_marks_delivered`: subscriber calls go through an
    `httpx.MockTransport`;
  - `test_delivery_backoff_and_dead_letter_after_8`: uses a controllable clock;
  - `test_dead_letter_is_audited`;
  - `test_all_routes_classified`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(events): event broker service`.

### Task 9: Audit service (PF-12 core)

**Files:**
- Create: `services/audit/pyproject.toml`, `services/audit/migrations/0001_audit.sql`,
  `services/audit/aalai_audit/{__init__,main,chain,api}.py`,
  `scripts/verify_audit_chain.py`
- Test: `services/audit/tests/test_audit_service.py`

**Interfaces:**
- Produces:
  - Table `audit_events`:
    - `seq bigserial pk` and `id text unique`;
    - all `AuditRecord` fields as columns, with `details` as jsonb;
    - `recorded_at`, `prev_hash char(64)` and `hash char(64)`.

    A trigger `audit_events_append_only` raises on UPDATE or DELETE. Indexes on
    `(actor_id, seq)`, `(tenant_id, seq)` and `(subject_pseudonym, seq)`.
  - `canonical_hash(prev_hash: str, record: dict) -> str`:
    `sha256(prev_hash + json.dumps(record, sort_keys=True, separators=(",",":"),
    default=str))`. The genesis `prev_hash` is `"0"*64`.
  - `append(conn, record: AuditRecord) -> int | None`:
    - takes `pg_advisory_xact_lock(7212001)`;
    - returns None if the ID already exists;
    - otherwise reads the last hash, inserts, and returns `seq`.
  - `verify_chain(conn, start_seq=1) -> tuple[bool, int, int | None]` returns (ok,
    checked, first_bad_seq).
  - The subscriber handler `"audit.recorded"` calls `append`. The service subscribes to
    `["audit.recorded"]`.
  - `GET /v1/audit/events?limit=50&before=<seq>` (SELF) returns `{"items": [...],
    "next_before": seq | null}`, filtered to `actor_id == principal.sub`. `limit` is at
    most 200 (else 422). Tenant and platform scopes are added in Plan 10.
  - `GET /internal/v1/audit/verify` (INTERNAL) returns `{"ok", "checked",
    "first_bad_seq"}`.
  - Its own outbox publisher appends locally (audit events about audit are not routed
    through `events`).
  - `scripts/verify_audit_chain.py [--env]` prints the verify result and exits non-zero
    if the chain is broken.

- [ ] **Step 1: Write failing tests**:
  - `test_append_builds_valid_chain`;
  - `test_duplicate_id_ignored`;
  - `test_update_and_delete_rejected`;
  - `test_tamper_detected`: drop the trigger in the test, edit a row, verify reports
    that `seq`;
  - `test_concurrent_ingest_keeps_chain_valid`: 20 threads × 10 records;
  - `test_self_query_only_returns_own_events`;
  - `test_limit_bounds`;
  - `test_all_routes_classified`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(audit): hash-chained audit service`.

### Task 10: API gateway

**Files:**
- Create: `gateway/pyproject.toml`, `gateway/aalai_gateway/{__init__,main,routes,proxy,ratelimit}.py`
- Test: `gateway/tests/test_gateway.py`

**Interfaces:**
- Produces:
  - `ROUTES: list[tuple[str, str]]`, a prefix → service table. Longest prefix wins:

    | Prefix(es) | Service |
    |---|---|
    | `/v1/users/register`, `/v1/auth`, `/v1/oauth`, `/.well-known/openid-configuration`, `/.well-known/jwks.json` | authentication |
    | `/v1/users` | user-profile |
    | `/v1/identity`, `/v1/dependents`, `/v1/agents`, `/v1/applications`, `/id/` | identity |
    | `/v1/businesses` | business-profile |
    | `/v1/tenants` | tenancy |
    | `/v1/roles`, `/v1/permissions` | authorization |
    | `/v1/consents`, `/v1/consent-policies` | consent |
    | `/v1/vault` | data-vault |
    | `/v1/r`, `/v1/vibe-in`, `/v1/widget`, `/v1/resources` | universal-access |
    | `/v1/notifications` | notifications |
    | `/v1/events`, `/v1/webhooks` | events |
    | `/v1/audit`, `/v1/security-events` | audit |

    The env `AALAI_GATEWAY_EXTRA_ROUTES` is a JSON list of `[prefix, service]`, used by
    the E2E tests.
  - `resolve(path) -> str | None`.
  - Proxy behaviour:
    - forwards the method, path, query and body;
    - forwards headers, minus hop-by-hop headers and minus any client header that starts
      with `x-aalai-service` or `x-aalai-internal`;
    - sets `X-Request-ID`, `traceparent` and `X-Forwarded-For`;
    - streams the response back.
  - Errors:

    | Case | Result |
    |---|---|
    | A path containing `/internal/` | 404 `not_found` |
    | An unknown prefix | 404 |
    | Upstream connection error | 503 `service_unavailable` |
    | Upstream timeout (30 s) | 504 `upstream_timeout` |
    | Body over 10 MB | 413 |

  - CORS: allowed origins `http://localhost:3100..3103` and `http://127.0.0.1:3100..3103`
    (override with `AALAI_GATEWAY_CORS_ORIGINS`), with credentials true.
  - `FixedWindowLimiter(kv)` per client IP: 300 requests/min overall, and 20/min for
    `/v1/auth/otp`. Over the limit → 429 `rate_limited` with `Retry-After`.
  - `/healthz`. `/readyz` reports each upstream's `/healthz` status in
    `{"services": {name: "up"|"down"}}`, returning 200 even when some are down.

- [ ] **Step 1: Write failing tests**, with upstreams faked by `httpx.MockTransport`:
  - `test_longest_prefix_wins`: `/v1/users/register` → authentication,
    `/v1/users/me` → user-profile;
  - `test_internal_paths_blocked`;
  - `test_spoofed_internal_headers_stripped`;
  - `test_upstream_down_503_envelope`;
  - `test_rate_limit_otp_20_per_minute`;
  - `test_cors_allows_portal_origins_only`;
  - `test_body_limit_413`;
  - `test_request_id_propagated`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(gateway): API gateway`.

### Task 11: Local run, cross-service E2E, CI

**Files:**
- Create:
  - `scripts/services.conf` (lines of `name|port|module`, initially `events`, `audit`
    and `gateway`);
  - `scripts/dev.sh`;
  - `scripts/migrate_all.py`;
  - `tests/e2e/{conftest.py,probe_service.py,test_audit_pipeline.py}`;
  - `.github/workflows/ci.yml`.
- Modify: `README.md` (run instructions).

**Interfaces:**
- Produces:
  - `scripts/dev.sh start|stop|status|restart [name...]`:
    - **start** runs `gen_service_keys.py`, then `migrate_all.py --env dev`, then each
      service as `.venv/bin/python -m <module>`, with logs at `var/logs/<name>.log` and
      PIDs at `var/run/<name>.pid`. It waits up to 15 s for each `/healthz`;
    - **stop** stops only PIDs it started;
    - **status** prints up or down for each service.
  - `migrate_all.py --env dev|test`: runs migrations for every service in
    `services.conf`.
  - E2E fixture `platform(tmp keys)`:
    - creates fresh `_test` databases;
    - launches `events` (9111), `audit` (9112), `probe` (9199) and `gateway` (9100) as
      subprocesses, with `AALAI_ENV=test`, `AALAI_SERVICES_FILE=services.test.json`,
      and `AALAI_GATEWAY_EXTRA_ROUTES='[["/v1/probe","probe"]]'`;
    - tears them down afterwards.
  - `probe_service.py`: a service built with `create_service`, offering:
    - `POST /v1/probe/things` (PUBLIC) → `uow.audit("probe.thing.created")`, returns 201;
    - `POST /v1/probe/fail` (PUBLIC) → raises `Conflict`.
  - CI: a GitHub Actions job with `postgres:18` and `redis:7` service containers and
    Python 3.10. It installs the deps and runs `pytest -m "not e2e"`, then
    `pytest -m e2e`.

- [ ] **Step 1: Write failing E2E tests** (marker `e2e`):
  - `test_mutation_reaches_audit_chain_via_gateway`: POST through the gateway, then poll
    the audit DB for up to 10 s and find the `probe.thing.created` record. `verify` is ok.
  - `test_failed_mutation_audited_as_error`: `/v1/probe/fail` gives a record with result
    `error` and reason `conflict`.
  - `test_outbox_survives_events_outage`: stop `events`, make 5 probe calls, restart
    `events`. All 5 reach audit exactly once.
- [ ] **Step 2:** Run `.venv/bin/pytest -m e2e -v`. Expected: FAIL.
- [ ] **Step 3:** Implement the scripts and fixture.
- [ ] **Step 4:** Run `.venv/bin/pytest -m e2e -v`, then the full suite
  `.venv/bin/pytest`. Expected: all PASS.
- [ ] **Step 5:** `scripts/dev.sh start && scripts/dev.sh status`. Expected: gateway,
  events and audit are **up**, and `curl -s localhost:8100/readyz` lists them as up.
  Then `scripts/dev.sh stop`.
- [ ] **Step 6:** Commit `feat: local runner, cross-service e2e, CI`.

---

## Roadmap: later plans (each written when its step starts)

| Plan | Delivers | Design § | Notes |
|---|---|---|---|
| 2 | `identity` + `authentication`: OTP, passkeys, TOTP, sessions, OIDC, QR login, DIDs, VCs | §6 | Core APIs `/users/register`, `/auth/qr/*` |
| 3 | `authorization` + `tenancy`: roles, decisions, tenants, RLS, quotas | §5.6, §7.1 | Moved ahead of profiles, because tenant RBAC is needed by `business-profile` |
| 4 | `user-profile` + `business-profile`: account data, branches, employees, tenant keys | §8.1, §8.3, §8.4 | `/users/me`, `/businesses`, `/branches` |
| 5 | `data-vault` + envelope format in both SDKs (Python + TS cross-compat) | §8.2 | Biggest crypto step |
| 6 | `consent`: data-blind Consent Manager | §7.2–§7.6 | `/consents/*` |
| 7 | `universal-access`: resource codes, Vibe-In, widget, API clients | §9 | `/vibe-in/resolve` |
| 8 | `notifications` + tenant webhooks and dead-letter admin in `events` | §10 | `/notifications/send` |
| 9 | Web apps: AALAI Access, user portal (vault keys), business portal, admin portal | §11 | UI |
| 10 | Audit, security and monitoring hardening: security events, incidents, usage, tenant/platform audit scopes, OTel | §10 | |
| 11 | Acceptance suite, backup/restore, OpenAPI export, SDKs, docs | §12 | Proves every criterion |
