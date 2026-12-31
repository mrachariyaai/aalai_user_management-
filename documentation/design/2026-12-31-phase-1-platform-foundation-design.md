# AALAI Platform Foundation (Phase 1): Design

Status: **approved** by the product owner · 2026-12-31
Source specs: *AALAI Phase 1: Platform Foundation*, *AALAI Master Implementation Plan*,
*AALAI Master Features List*, *Persistent Intelligence* (all supplied by the product owner
on 2026-12-31). They are committed under `documentation/source-specs/` in delivery step 1.

---

## 1. Intent

AALAI's later apps (Queue, Appointment, Self-Checkout, Zenseva, and the rest) all need the
same things: one identity, a login, profiles, business tenancy, roles, consent, secure
storage, QR/NFC entry, notifications, events and audit. Phase 1 builds those **once** as a
reusable platform, so no app has to implement them again.

Phase 1 also lays the ground for AALAI to register as a **Consent Manager under India's
DPDP Act**. The consent layer is therefore built **data-blind**: it brokers consent and
carries encrypted data, but it can never read the personal data it carries.

Phase 1 is done when **a user and a business can register, establish identity, manage
permissions and securely access authorized services**, and the acceptance criteria in
§12 are shown to pass.

## 2. Goals, non-goals, anti-goals

**Goals**
- The 12 modules PF-01 to PF-12 as **12 microservices** behind one API gateway, each
  with its own database and API.
- A **data-blind Consent Manager** and an **end-to-end encrypted personal data vault**:
  the user holds the keys, and AALAI's servers only ever store or relay ciphertext.
- The 15 core APIs from the spec (§14), plus the supporting APIs each module needs.
- A separate **AALAI Access** login app, plus three inside portals: user, business, admin.
- An automated test suite that proves the acceptance criteria, including security tests.
- OpenAPI specs, database schema, Python and TypeScript integration SDKs (including the
  shared encryption format), and run, backup and operations docs.
- The connection points Persistent Intelligence will need in Phase 2 (§16).

**Non-goals (Phase 1)**
- **Persistent Intelligence (Milvus memory, preference and context intelligence).** This
  is the next project, designed separately after Phase 1. It runs as its own role, *AALAI
  Intelligence* (§5.2). It gets data the same way any business does: by asking the user
  through the Consent Manager.
- Agent runtime, LangGraph, digital twins (Phase 2). Phase 1 gives agents an *identity*,
  *authorization* and an *encryption key* only.
- App store, ERP connectors, Shopify (Phase 3). Phase 1 only stores a business's ERP
  connection settings, encrypted.
- Business apps: Queue, Appointment, Checkout and the rest (Phase 4).
- Flutter mobile app. Every mobile action, such as QR-login approval or approving a new
  device, is exposed as an API, and the user portal can perform it for validation. The
  existing `AALAI_Mobile_App` (Expo) connects in checklist step 12.
- Inbound WhatsApp conversations and edge/offline execution (Omnichannel P1, Phase 6).
  WhatsApp is an outbound notification channel only.
- Kubernetes production deployment. Phase 1 ships deployment *configuration* only.
- Integrating the existing Flask `platform_api` and the user and business apps (checklist
  step 12). §11 describes how; it is built after Phase 1 is accepted.

**Anti-goals: failures even if everything "works"**
- The Consent Manager, or any AALAI server component, able to read a person's vault
  data or the data packages it relays.
- Any code path that gives a business, app or agent a person's data without a live
  consent grant.
- One business able to see another business's rows, through any API or a missed
  `WHERE` clause.
- Silent writes: a state change with no audit record.
- Vendor branding (Keycloak, Odoo, any provider) visible to users.
- Login/access screens mixed into the inside portals, or inside-portal screens shown
  before login.
- Services that read each other's databases, or share domain logic through common code.

## 3. Constraints

- **AALAI rules** (`AALAI_LOCAL_CONTEXT.md`): AALAI is the control layer and owns
  identity, consent, context, sessions and orchestration. Odoo/ERP is an internal
  execution layer and never user-facing. **AALAI IDs are master identifiers.** External
  records map *to* them. Keep identity, consent, context, communication, ERP, protocol and
  integration separate. Login pages stay separate from inside portals.
- **AALAI architecture constraints:** no data access without a consent grant, all
  mutations emit audit events, no direct ERP coupling, agents get no ambient access.
- **DPDP Act and Rules 2025, Consent Manager obligations (First Schedule)**:
  - it must not be able to read the personal data it makes available;
  - it acts as the user's fiduciary;
  - it must avoid conflicts of interest with Data Fiduciaries;
  - it keeps consent records (given, denied, withdrawn, with their notices) for at least
    **7 years**.

  Also: purpose limitation, data minimization, revocable consent, verifiable guardian
  consent for children, and the rights to access and erasure.
- **This machine:** Python 3.10, PostgreSQL 18 (user `ram` can create databases but not
  roles, and is not superuser), Redis, Node 24, Java 19, Ollama. **No Docker access.**
- **Ports in use by existing AALAI services:** 3007, 3008, 3009, 3030, 5000, 5050, 6060,
  27018. Phase 1 uses **8100** for the API and **3100–3103** for the web apps.
- **Acceptance environment:** localhost with throwaway test data. The identity domain,
  passkey domain (WebAuthn RP ID) and channel providers are configuration. They must be
  fixed before any real pilot user registers, because passkeys and `did:web` IDs cannot
  move domains.

## 4. Approaches

| # | Approach | Trade-off | Outcome |
|---|---|---|---|
| 1 | New FastAPI modular monolith | Simplest to run and test; one deploy | Chosen first, then replaced by D6 |
| 2 | Rebuild inside the existing Flask `platform_api` | Existing apps work sooner. The 14k-line single file and JSON stores carry into the foundation, and its identity/consent components are staged as deleted in git. | Not picked |
| 3 | **Microservices: one FastAPI service per spec module (12) behind an API gateway, each with its own database** | Each module deploys, scales and fails independently, and the Consent Manager is physically separate. Costs more processes, network calls between services, and eventual consistency. | **Picked by the product owner (D6)** |

**Platform components: built-in defaults behind adapters (decided).**

| Concern | Spec technology | Phase 1 default | Adapter seam |
|---|---|---|---|
| Identity provider / SSO | Keycloak | Built-in AALAI auth service, OIDC-compatible (discovery, JWKS, auth code + PKCE) | `IdentityProviderAdapter`: Keycloak can broker enterprise SSO later |
| Policy engine | Open Policy Agent | Built-in RBAC+ABAC engine in the authorization service, with policies held as data | `PolicyEngine`: OPA later |
| Event broker | Kafka | Per-service transactional outbox + the events service as the broker | `EventBroker`: Kafka or AWS EventBridge |
| Server key management | Vault / cloud KMS | Local master-key file, envelope encryption (tenant and platform keys only) | `KeyManager`: AWS KMS / HashiCorp Vault |
| Object storage | S3-compatible | Local filesystem store | `ObjectStore`: S3/MinIO |
| SMS / WhatsApp / push | MSG91 · WhatsApp Business · FCM | Console and dev-inbox drivers. SMTP sends for real when configured. | `ChannelDriver` per provider |
| Observability | OTel, Prometheus, Grafana, Loki | OTel tracing across services, `/metrics` per service, JSON logs | Exporter configuration |

**Consent and vault model (decided): data-blind, user-held keys**, following India's
Account Aggregator pattern. Rejected alternative: a server-side vault whose keys AALAI
holds. It is simpler and loses no data when a user loses their key, but AALAI could then
read what it carries, which a Consent Manager must not.

## 5. Architecture

### 5.1 Repository and services

```
aalai-platform/
├── apps/                      # React 19 + Vite + TypeScript + TanStack Router/Query + Tailwind + shadcn
│   ├── access/          3100  # AALAI Access: login only (register, OTP, passkey, QR login, recovery)
│   ├── user-portal/     3101  # inside app for individuals; holds the user's vault keys
│   ├── business-portal/ 3102  # inside app for business owners/admins/managers
│   ├── admin-portal/    3103  # inside app for platform administrators
│   └── mobile-app/            # README only in Phase 1 (API contract for the mobile client)
├── gateway/             8100  # API gateway: the only public entry point
├── services/                  # each: aalai_<name>/ (main, api, internal_api, service, repo, schemas), migrations/, tests/
│   ├── identity/        8101  # PF-01  identities, DIDs, VCs, devices, dependents, agents, applications, external links, pseudonyms
│   ├── authentication/  8102  # PF-02  OTP, passkeys, TOTP, sessions, tokens, OIDC, QR login, recovery
│   ├── user-profile/    8103  # PF-03  account data, vault-section metadata, preferences
│   ├── business-profile/8104  # PF-04  businesses, branches, departments, employees, catalogue, tenant keys
│   ├── tenancy/         8105  # PF-05  tenants, configuration, app configuration, quotas
│   ├── authorization/   8106  # PF-06  roles, permissions, assignments, policy decisions
│   ├── consent/         8107  # PF-07  AALAI Consent Manager (data-blind)
│   ├── data-vault/      8108  # PF-08  ciphertext store, wrapped keys, classifications, retention
│   ├── universal-access/8109  # PF-09  resource codes, QR/NFC/deep links, Vibe-In, widget
│   ├── notifications/   8110  # PF-10  templates, sends, channels, inbox, delivery logs
│   ├── events/          8111  # PF-11  event log, subscriptions, delivery, webhooks, dead letters
│   └── audit/           8112  # PF-12  hash-chained audit, security events, incidents, usage
├── shared/
│   ├── python/aalai_common/   # service framework only, no domain logic (see 5.3)
│   ├── schemas/               # each service's openapi.json, CloudEvents schemas, internal API contracts
│   ├── security/              # policy data, data-classification registry, purpose catalog, envelope spec, service key registry
│   └── sdk/  python/  typescript/
├── infrastructure/            # docker-compose and Kubernetes manifests (config only here); env templates; CI
├── scripts/                   # dev.sh start|stop|status, migrate-all, seed_demo, backup.sh, restore.sh, create-platform-admin
├── tests/                     # cross-service E2E, security matrix, crypto cross-compat
└── documentation/
```

The frontend follows the existing AALAI web apps (`user_app_web`, `biz_app_web`), not
Next.js. These are client-rendered portals and don't need server rendering.

### 5.2 Roles and key separation

These roles are enforced by separate services, separate databases and separate keys. The
Consent Manager is its own service with its own database, so it can be **moved to its own
legal entity or infrastructure** if counsel requires it.

| Role | Services | Can read | Holds keys |
|---|---|---|---|
| **AALAI Consent Manager** | `consent` | Consent metadata only: who, purpose, field *names*, status, timestamps | Its own artefact-signing key. **No** data-decryption key of any kind. |
| **Personal Data Vault** | `data-vault` | Ciphertext only | None. Keys live on the user's devices. |
| **Account service** | `identity`, `authentication`, `user-profile` (account part), `notifications` | The minimum account data needed to run an account (§8.1) | Server envelope key for account data |
| **Business platform** | `business-profile`, `tenancy` | The tenant's own data, plus data that users shared *with that tenant* | Per-tenant key pairs, held in `KeyManager` |
| **Requesters** | external apps, agents, *AALAI Intelligence* (Phase 2) | Only data packages encrypted to their own key | Their own private keys |

An automated test proves the `consent` and `data-vault` services have no dependency on
`KeyManager` or any decrypt function, and no configuration for a key.

### 5.3 Service boundaries

- **Own data:** each service owns one database (`aalai_<service>`). No service connects
  to another service's database.
- **Calls between services:** these use internal endpoints under `/internal/v1/...`,
  which the gateway never exposes.
  - **Authentication:** service JWTs. Each service has its own ES256 key pair, the
    audience is the target service, and they live 60 seconds. Receivers verify them
    against the service key registry, so internal calls don't depend on the
    authentication service being up.
  - **Contracts:** written in `shared/schemas`.
- **Async:** each service writes to its own outbox. Its relay publishes to the `events`
  service, which delivers to subscribers (§5.8).
- **Shared code:** only `aalai_common`, the framework. It covers config, DB sessions and
  the RLS tenant context, the migration runner, IDs, errors, token and service-JWT
  verification, the outbox and relay, audit emission, the authorization client with its
  cache, access classes, the HTTP client with retries and timeouts, and observability. A
  test fails if any service imports another service's package or adds domain logic to
  `aalai_common`.
- **Sync call direction** (A → B means A may call B):
  - every service → `events`, `audit`
  - everyone needing identity lookups → `identity`
  - everyone needing decisions → `authorization`
  - `business-profile` → `tenancy`
  - `universal-access`, `notifications` → `consent`

  `identity`, `authorization`, `events` and `audit` call no other domain service
  synchronously. Anything else goes through events.
- **Resilience:** every internal call has a timeout and bounded retries. A service that
  can't reach `authorization` **denies** (fails closed). A service that can't reach
  `events` or `audit` keeps working, because its outbox holds the records until they can
  be delivered.

### 5.4 Runtime

- 12 services plus the gateway run as separate FastAPI + Uvicorn processes on ports
  8100–8112. Background work (outbox relay, notification dispatch, consent expiry,
  event delivery, retention) runs inside the service that owns it.
- One local PostgreSQL 18 server with a database per service (`aalai_<service>` for
  dev, `aalai_<service>_test` for tests). The code uses SQLAlchemy 2.0 with psycopg 3.
  Each service's schema is owned by its own SQL migrations.
- One Redis server. Each service has its own key prefix. The session-revocation set is
  written only by `authentication` and read by all. Unit tests use an in-memory KV.
- **Gateway** (8100): the only port the web apps and external clients use. It handles
  routing by path, request IDs, trace propagation, CORS for the four apps, rate limits
  and body-size limits. It passes the bearer token through, and each service verifies it
  again (zero trust).
- **Local run with no Docker:** `scripts/dev.sh start|stop|status` launches all 13
  processes and the four web apps. `infrastructure/` holds docker-compose and Kubernetes
  manifests for hosts that have them.
- API paths are versioned under `/v1`.

### 5.5 Identifiers

- **AALAI ID**: a type prefix plus a ULID: `usr_…`, `biz_…`, `agt_…`, `app_…`, `ten_…`.
  It is the master key everywhere and is never reused.
- **DID**:
  - users and businesses: `did:web:<AALAI_ID_DOMAIN>:id:<ulid>`, with the DID document
    hosted by the platform;
  - agents and external apps: `did:key` derived from their own P-256 key.

  DID documents also publish the subject's **encryption public key**.
- **Resource identifier**: `aalai:<kind>:<id>` plus an 8-character short code, used in
  QR codes, NFC tags and deep links (§9).
- **External links**: `external_identity_links` (system, external_id → AALAI ID). This is
  how Odoo and legacy records map *to* AALAI IDs.
- **Pseudonyms**: each person has a random pseudonym secret held by the account service.
  Audit, access-log and consent-record rows identify a person as HMAC(secret, AALAI ID).
  Erasure deletes the secret, so retained rows become unlinkable.

### 5.6 Tenancy and isolation (PF-05)

- Registering a business creates a **tenant**. The hierarchy is organization (business)
  → branch → department.
- Every tenant-owned table has `tenant_id`, with **Row-Level Security enabled and
  FORCED** (forced because no separate DB role can be created here). The policy is
  `tenant_id = current_setting('app.tenant_id')`.
- In every service, the `aalai_common` middleware resolves the tenant from
  `X-AALAI-Tenant`. It checks with `authorization` that the caller holds a role there
  (cached for 30 s, and invalidated by role events). It then runs
  `SET LOCAL app.tenant_id` in the request transaction. With no
  tenant set, tenant tables return **zero rows**.
- Platform-admin cross-tenant reads use `SET LOCAL app.platform_scope`, set only by one
  guarded function after an admin check. Every use is audited.
- Each tenant can have its own configuration and app configuration. Quotas (API
  calls/day, notifications/month, storage) come from the tenant's plan and are counted
  in Redis.
- Production note (documented, not built): the API runs as a non-owner DB role, and
  migrations run as the owner.

### 5.7 Request pipeline

Each request goes through these steps in order:
1. Gateway: request ID, trace context, CORS, rate limit, and routing to the service.
2. Service: the steps below.
3. Authentication: the JWT is verified against JWKS, and the session is checked live.
4. Tenant context.
5. Route **access class** (§7.6).
6. Handler.
7. Request-level audit record, written for **every** mutating request and every auth
   endpoint.

Audit records and events are written to the service's own outbox **in the same
transaction** as the change, and then delivered to `audit` and `events`. No write is
silent, even while `audit` is down.

### 5.8 Events (PF-11)

- **Transactional outbox in every service:** the `event_outbox` row is written in the
  same transaction as the change. The service's relay publishes batches to `events` with
  `FOR UPDATE SKIP LOCKED`. `events` stores every event in its log, matches
  subscriptions, and delivers to internal services (`/internal/v1/events`) and to tenant
  webhooks. Audit records travel as `audit.recorded` events to the `audit` service.
- CloudEvents 1.0 envelope. Payloads carry IDs and metadata, **never personal values**.
- Subscribers:
  - internal services subscribe through a registration in their config;
  - per-tenant external webhooks are HMAC-signed.

  Handlers are idempotent (`event_deliveries` is unique per event and handler). Failed
  deliveries retry with backoff and are dead-lettered after 8 attempts.
- Catalog: `user.registered`, `business.registered`, `branch.created`,
  `consent.requested`, `consent.granted`, `consent.revoked`, `consent.expired`,
  `consent.data_shared`, `user.vibe_in`, `app.activated`, `session.expired`,
  `session.revoked`, `device.registered`, `vault.section_updated` (section name only),
  `profile.updated`, `identity.deletion_requested`, `identity.deleted`.
- Handlers the spec requires:
  - `user.registered` initializes the profile;
  - `business.registered` creates the tenant;
  - `consent.revoked` invalidates caches and tells the requester to erase;
  - `branch.created` initializes branch configuration;
  - `session.expired` terminates access;
  - `profile.updated` refreshes authorized context.

## 6. Identity and authentication (PF-01, PF-02)

**Identity (PF-01)**
- Tables: `identities` (kinds: user, business, agent, application), `identity_credentials`
  (email, mobile, passkey, TOTP, recovery codes, with verified flags), `devices`.
- **Verification:**
  - email and mobile, by OTP;
  - business, by a registration-number format check (GSTIN/Udyam) plus platform-admin
    approval.

  Each verification issues a **Verifiable Credential** (VC-JWT, ES256, signed by the
  platform DID).
- **Digital Identity Card:** the card fields, a signed short-lived QR payload, and an NFC
  NDEF URI payload.
- **Federation:** registered applications sign users in through OIDC (auth code + PKCE).
  Every app's token carries the same AALAI ID. Tokens never carry personal claims (§7.5).
- **Dependents.** There are two link types:
  - **`guardian`, for a minor.** The minor has no login of their own. The guardian
    approves consent for the minor's data, and holds the minor's vault keys on their own
    devices. At 18 the minor claims the identity: the vault keys are handed to the minor's
    device, the guardian's copies are deleted, the link ends, and any grants the guardian
    gave must be re-confirmed within 30 days or they expire.
  - **`family_delegate`, for an adult (for example an elder).** The adult has their own
    login and gives a relative limited authority. The adult can always see and revoke it.

  Guardian verification goes through a `GuardianVerifier` adapter. The Phase 1 default
  is a verified mobile plus an adult self-declaration. A DigiLocker-style verifier is
  needed before any real children's data. Court-appointed guardianship is out of scope.
- **Agents:** registered by a developer or business owner. They authenticate with client
  credentials (`private_key_jwt`) and have their own encryption key. By default they have
  **zero** permissions.

**Authentication (PF-02)**
- **Passwordless only.** The first factors are OTP (mobile or email), passkey (WebAuthn)
  and QR login. TOTP is an optional second factor and is **required for platform admins**.
  A passkey counts as MFA on its own.
- **OTP:** 6 digits, stored as an HMAC in Redis, 5-minute TTL, 5 attempts. Sends are
  rate-limited per destination and per IP. In dev, codes go to a dev-inbox endpoint.
- **Tokens:**
  - access tokens are ES256 JWTs, valid 10 minutes, carrying the session ID;
  - refresh tokens are opaque, rotated on every use and stored hashed, and **reuse
    revokes the whole token family**;
  - JWKS and OIDC discovery are published.
- **Sessions:** the `sessions` table is the source of truth, cached in Redis. Every
  request checks that its session is live, so a remote revocation applies to the next
  request. Users can list and revoke sessions and devices.
- **QR login:**
  1. The browser calls `POST /auth/qr/session` and gets back a session ID, a nonce, a
     signed QR payload and a poll secret. The session expires after 2 minutes.
  2. A signed-in mobile session calls `POST /auth/qr/approve`. It is shown which app,
     browser and location is asking.
  3. The browser polls with its poll secret and receives tokens **once**.
- **Recovery:** through a second verified channel or a recovery code. Recovery restores
  *login*. It does not restore *vault data* (§8.2). It revokes all sessions and raises a
  security event.
- **Browser apps** never store tokens in `localStorage`. The access token is kept in
  memory, and the refresh token is an httpOnly SameSite=Strict cookie.

## 7. Consent Manager and authorization (PF-06, PF-07)

### 7.1 Authorization (PF-06)
- Tables: `roles`, `permissions`, `role_permissions`, `role_assignments` (identity, role,
  tenant, optional branch/department scope, expiry, granted_by).
- System roles: individual user, business owner, business administrator, branch
  manager, employee, AI agent, developer, platform administrator. Tenants can add custom
  roles built from existing permissions.
- `authorize(subject, action, resource, context) → {allow, reason, obligations}`:
  - RBAC checks that a role carries the permission;
  - ABAC rules add: same tenant, branch within scope, assignment not expired, agents only
    with an explicit grant, dependents only within the guardian's scope.
- Every decision on a protected resource is logged. Denials always raise an audit event.

### 7.2 Consent records (PF-07, schema `cm`)
- **`consent_policies`**: a requester (tenant, app or agent) declares each **purpose**:
  code, plain-language notice, the field names it may ask for, permissions, maximum
  duration, and retention. Requests outside a declared purpose are rejected.
- **`requester_keys`**: each requester's registered encryption public key, taken from
  its DID document or registered by the business platform for a tenant.
- **`consent_requests`**: requester, data principal, purpose, requested field names,
  permissions (read/write/share), duration, optional delegate (agent) or share recipient.
- **`consent_grants`**: approved scope (field names, permissions, delegate or recipient),
  `expires_at`, status, version. A grant can be exported as a signed **consent artefact**
  (JWT). The artefact is never trusted on its own: every check reads the live status.
- **`data_packages`**: ciphertext only, encrypted to one requester's key, linked to a
  grant and version.
- **`consent_records`**: append-only history of every request, approval, denial,
  withdrawal and notice, kept for **7 years**, with the person identified by pseudonym.

### 7.3 Lifecycle
1. **Request.** The requester sends a request (purpose, fields, duration). The engine
   **evaluates** it:
   - Is the purpose declared?
   - Are the fields within the purpose? (minimization)
   - Is the duration within the maximum?
   - Is the requester trusted, and not blocked by this user?
   - Do the user's consent preferences allow it?
   - Are any fields classed *sensitive*? They need approval **one field at a time**.
2. **Notify.** The user is notified and sees the request in the user portal.
3. **Approve or reject.** The user approves, in full or for a subset of fields, or
   rejects. On approval, the **user's device**:
   - decrypts only the approved fields from its vault;
   - builds the data package;
   - encrypts the package to the requester's public key;
   - uploads it.

   The Consent Manager issues the grant and stores the package. It cannot read the
   package.
4. **Access.** The requester fetches the package with `GET /v1/consents/{grant}/data`.
   The Consent Manager checks the grant **live** (not revoked, not expired, within scope),
   releases the ciphertext, and writes a `data_access_logs` row. The requester decrypts
   it with its own key.
5. **Ongoing grants.** When the user updates a vault section covered by active grants,
   the user portal re-encrypts the changed fields for each grantee and uploads new
   package versions.
6. **Write permission.** A requester holding a write grant can **deposit** items into the
   user's vault, encrypted to the user's public key. Examples: a receipt, a report.
7. **Revocation and expiry.** No further fetches are allowed, effective on the next call.
   `consent.revoked` or `consent.expired` goes to the requester with an **erase
   obligation**. The SDK's webhook handler erases locally held copies and confirms
   erasure. The confirmation is recorded.
8. **Renewal.** Renewal creates a new grant version, plus a new package if the fields
   changed.
9. **Application trust.** Each application has a platform trust level (unverified,
   verified, platform). Each user also has a block/allow list.

### 7.4 Consent check
`POST /v1/consents/check` {principal, purpose, fields, permission} → {allowed, granted
fields, denied fields, grant_id, expires_at, reason}.
- It uses metadata only. Inside the platform, the same engine runs as the FastAPI
  dependency `require_consent(...)`.
- It is a **status** check. It never returns data: data moves only through packages.

### 7.5 What a business or app learns without a grant

| Situation | Without a grant | Only with an approved grant |
|---|---|---|
| App sign-in (OIDC) | AALAI ID and DID only | Name, email and mobile go in a data package approved on the AALAI Access sign-in consent screen. `userinfo` returns that package. Revoking takes effect on the next call. |
| Employee invite | The contact details the business typed in itself | Accepting the invite creates an `employment` grant (name, work contact), shared as a package to the tenant's key |
| Vibe-In | A per-tenant pairwise visitor reference and the visit time | Name, contact and preferences, through the consent requests the visit prepares |
| Sending a consent request | Allowed only to users with a touchpoint with that tenant: Vibe-In, scanning its QR, signing in to its app, or an accepted invite | — |
| Business has only a phone number | AALAI sends an invite link on the business's behalf. The response never reveals whether the number has an account. | — |

### 7.6 Proving 100% enforcement
Every route must declare exactly one **access class**:

| Class | Meaning |
|---|---|
| `public` | No auth (health, discovery, JWKS, resolving a QR code) |
| `self` | The caller's own data only |
| `tenant` | Business operations, RBAC inside the caller's tenant |
| `consent` | Another person's data, so needs a live grant |
| `platform` | Platform-admin only |

A test fails if any route is unclassified. Security tests call every `consent` route
without a grant, and with a revoked or expired one, and expect denial each time. Phase 1
`consent` routes:
- fetching a data package;
- `userinfo` beyond the AALAI ID;
- depositing into a user's vault;
- sharing to a recipient;
- sending marketing notifications.

## 8. Profiles and data vault (PF-03, PF-04, PF-08)

### 8.1 Account data vs vault data
| Kind | What | Who can read it |
|---|---|---|
| **Account data** (kept minimal) | Display name, preferred language, verified mobile/email, communication-channel preferences, quiet hours, notification opt-outs | Account service: needed to sign in, notify and display. It is encrypted at rest with a server key. Mobile and email also get a blind index so login can look them up. |
| **Consent preferences** (the spec's "privacy profile") | What kinds of requests the user allows | Consent Manager. This is its own domain. |
| **Vault data** | The spec's profile sections: basic details beyond the above, lifestyle, shopping, location, family, service. Plus documents and anything businesses deposit. | **Only the user's devices** and the requesters the user shares a package with |

### 8.2 Personal data vault (end-to-end)
- **User keys:**
  - a **vault master key** (VMK), used to encrypt their own items;
  - a P-256 **encryption key pair**, used for data others deposit and for receiving
    shares;
  - a **device key pair** for each device. These are created and kept on the device:
    in Phase 1, the user-portal browser, as non-extractable WebCrypto keys in IndexedDB.
- **What the server stores:** ciphertext items, and the VMK and private key wrapped for
  each enrolled device and for the recovery key. It **never** holds anything that can
  unwrap them.
- **Setup:** when a user first opens the vault, the portal creates the keys and shows a
  **recovery key** (128-bit random, shown once). The user must confirm they saved it.
- **New device:** either an existing device approves it (the same pattern as QR approval;
  the key is wrapped to the new device's public key and relayed by the server), or the
  user enters the recovery key.
- **Lost all devices *and* the recovery key:** the user can still sign in, but their
  vault starts empty. Data already shared with businesses stays with those businesses
  under their grants. The portal says this plainly at setup.
- **Encryption format:** JWE (ECDH-ES+A256KW with A256GCM, P-256) for packages and
  deposits. AES-256-GCM under per-item keys derived from the VMK for the user's own items.
  The format is specified in `shared/security/envelope.md`, implemented in both SDKs,
  and covered by a cross-compatibility test (TypeScript encrypts, Python decrypts, and
  the reverse).
- **Tables:** `vault_items` (owner, section/type, ciphertext, key reference, version),
  `wrapped_keys`, `data_classifications` (field → public/internal/personal/sensitive/
  special; the default retention; whether explicit consent is needed), and
  `retention_policies`.
- **Documents** are encrypted on the device before they reach the `ObjectStore`.
- **Export:** the user portal fetches the ciphertext and decrypts it locally. The user
  downloads a JSON bundle plus documents.
- **Deletion:** the user requests it, and a 7-day grace period follows. The platform
  then deletes the vault items, wrapped keys, account data and pseudonym secret, and
  emits `identity.deleted`. Kept with no personal values, under pseudonym only:
  - consent records, for at least 7 years;
  - access and audit logs, for at least 1 year.

### 8.3 User profile (PF-03)
- Tables: `users` (account data), `user_profiles` (one row per vault section, holding
  metadata only: section, version, updated_at), `user_preferences` (account-level
  preferences), `dependents`.
- "Service profile" (connected businesses) comes from the user's grants and links.
- Changes emit `vault.section_updated` or `profile.updated`, carrying metadata only.

### 8.4 Business profile and business data (PF-04)
- Tables:
  - `businesses`: verification state, category, description, contact, policies,
    subscription plan;
  - `branches`: location, operating hours;
  - `departments`;
  - `employees`: each linked to an AALAI user ID;
  - `catalogue_items`: a basic product/service catalogue.
- Every business and branch gets a resource identifier and a QR code. App activation
  goes in `tenant_applications` (`app.activated`).
- **Business data** (tenant data, ERP connection settings, packages received from users)
  uses server-side envelope encryption under a **per-tenant key** from `KeyManager`. Each
  tenant also has an encryption key pair, so users can share packages with it. The
  business platform decrypts packages for that tenant's own use. The Consent Manager
  never holds tenant keys.
- **Backup and recovery:**
  - `backup.sh`: pg_dump plus the object store, with the server master key backed up
    separately;
  - `restore.sh`;
  - an automated test that restores into a scratch database and checks counts,
    audit-chain integrity and that tenant data still decrypts.

  User vault backups are ciphertext. Users recover their own keys with their recovery
  key.
- Master-key rotation (server side) re-wraps the tenant keys. Rotation is a script.

## 9. Universal access (PF-09)

- **Resource identifiers:** `resource_identifiers` maps a short code → `aalai:<kind>:<id>`
  plus the actions available. The **same code** works in a QR image, an NFC tag (NDEF
  URI) and deep links (`https://<host>/r/<code>`, `aalai://r/<code>`). It resolves through
  `GET /v1/r/{code}`.
- **Vibe-In:** a signed-in user calls `POST /v1/vibe-in/resolve` {code, optional
  location}. The response gives the business/branch context and the services activated
  there. The call:
  - opens a time-bound **context session**;
  - emits `user.vibe_in`, with a pairwise visitor reference;
  - **prepares** the consent requests the services need, but never grants them.

  Location is used to resolve the request and is not stored.
- **QR login:** §6.
- **Website widget:** a loader script plus `/v1/widget/config/{client_id}`. It opens AALAI
  Access for the tenant's registered app.
- **API access:** registered applications get client credentials and tenant-scoped,
  permission-limited tokens. API keys are stored hashed in `access_tokens`.
- **WhatsApp:** outbound deep links only. **Edge:** out of scope; resource records reserve
  an `edge` endpoint field.

## 10. Notifications and audit (PF-10, PF-12)

**Notifications (PF-10)**
- Tables: `notification_templates` (platform or tenant, channel, locale, versioned, safe
  `{{var}}` rendering), `notifications`, `delivery_logs`, plus an in-app inbox.
- Channels: in-app, email (SMTP), SMS, WhatsApp, push. The user's account preferences set
  the channel order, quiet hours and opt-outs.
- **Categories:**
  - `security` always delivers;
  - `transactional` needs a relationship (an active grant or employment);
  - `marketing` needs a grant for the marketing purpose.
- **What a template may contain:** only account data (such as the display name) and
  non-personal values. Vault data never goes into a notification.
- `POST /v1/notifications/send` needs the `notification.send` permission plus the
  category rule above.
- The worker handles scheduled reminders and event-triggered sends (consent requested,
  new-device login, device approval). It retries with backoff, dead-letters after 5
  attempts, and enforces tenant quotas.

**Audit and governance (PF-12)**
- `audit_events` is **append-only** (a trigger rejects UPDATE/DELETE) and **hash-chained**.
  A verification endpoint and a script check the chain. Each row records:
  - the actor and actor type (user, agent, application, system), and on-behalf-of;
  - tenant, action, resource, result and reason;
  - request and trace IDs, IP and device;
  - details, **with no personal values**, and the person **by pseudonym** (§5.5).
- Other logs:
  - `login_events`;
  - `data_access_logs`, kept at least 1 year;
  - the authorization decision log;
  - `security_events`, with severity and an open → acknowledged → resolved workflow (the
    Phase 1 incident management). High-severity events notify platform admins.
- Detected: repeated failed logins or OTP attempts, refresh-token reuse, cross-tenant
  attempts, spikes in consent denials, new-device logins, and package fetches after
  revocation.
- API usage is counted per tenant, app and route, and feeds tenant-level reports.
- `GET /v1/audit/events`:
  - users see events about themselves;
  - tenant admins see their tenant's;
  - platform admins see everything.
- Observability: OpenTelemetry tracing (the trace ID is stored on audit rows), Prometheus
  `/metrics`, JSON logs ready for Loki, and Grafana dashboards as files.

## 11. Portals, SDK and future integration

- **AALAI Access** (`apps/access`, port 3100): register, OTP, passkey, QR login (shows
  the code and waits), recovery, and the sign-in consent screen. It is the only place
  login happens. Portals redirect here and receive the user back via auth code + PKCE.
- **User portal** (3101):
  - **Vault:** setup and recovery key, devices and key approval for new devices, profile
    sections (encrypted on the device), dependents, export and deletion.
  - **Consent:** an inbox to approve all, approve some or reject (approval builds and
    encrypts the package), active grants with revoke and renew, and access history.
  - **Account:** sessions, notification inbox and preferences, "approve a login" (the
    mobile QR step), and the digital ID card.
- **Business portal** (3102):
  - business registration and verification;
  - branches, departments and hours;
  - employees and roles;
  - consent purposes, and the requests sent with their status;
  - received data (decrypted for this tenant);
  - QR codes and app activation;
  - notifications and templates;
  - tenant audit and usage.
- **Admin portal** (3103, requires TOTP or a passkey):
  - tenants and the business verification queue;
  - security events and incidents;
  - audit search and chain verification;
  - applications and their trust levels;
  - platform roles.
- AALAI branding only.
- **SDKs (Python, TypeScript):**
  - token verification via JWKS;
  - consent checks;
  - package fetch and decrypt;
  - the erase-on-revoke webhook handler;
  - webhook signature verification;
  - notifications;
  - a typed client for the core APIs generated from OpenAPI.
- **Step 12, existing apps (after acceptance):** the Flask `platform_api`,
  `user_app_web` and `biz_app_web` validate AALAI tokens and become requesters through the
  Consent Manager. Legacy users and Odoo records map to AALAI IDs through
  `external_identity_links`.

## 12. Acceptance criteria and how each is proven

| Criterion | Proof in the test suite |
|---|---|
| Cross-application identity | E2E: two registered apps sign in the same user via OIDC and get the same AALAI ID and DID |
| Zero cross-tenant access | Security matrix: every `tenant` route called with tenant A credentials against tenant B resources returns 0 successes; raw SQL with no or a wrong `app.tenant_id` returns 0 rows on every tenant table |
| Consent enforcement 100% | Route-classification test, plus no-grant, revoked and expired probes on every `consent` route |
| Revocation within SLA | SLA: package fetches and checks are denied on the **next request** (≤1 s); the requester is notified within **60 s**. Tests revoke a grant, try to fetch, expect denial, and check that the erase obligation was delivered. |
| **Data-blind Consent Manager** (added) | (a) A test seeds known personal values through the client SDK, then scans every `cm` and `data_vault` table, the logs, the outbox and the audit rows, and finds none of them in plaintext. (b) Key-separation import test (§5.2). (c) A package can be decrypted only with the requester's private key. |
| Auth and access audit 100% | One test per required event (logins, OTP, passkey, MFA, QR approval, refresh, revoke, recovery, role assignment, the consent lifecycle, package fetch, vault deposit, export and deletion, authorization denials, admin actions) asserts the audit row; the chain verifies |
| User and business onboarding | E2E: register user → verify → vault setup → register business → tenant → branch → employee invite accepted (employment grant) → role assigned |
| QR login | E2E: browser session → mobile approval → tokens issued once; expired, replayed and wrong-poll-secret cases are rejected |
| API docs 100% | OpenAPI export test: every operation has a summary, tag, request/response schema and error schema; the spec is committed to `shared/schemas` |
| Critical workflows 100% | The E2E suite runs in CI and must be green. The browser-side vault flows are tested through the TypeScript SDK in Node. |
| Backup and recovery | Automated backup → restore into a scratch DB → counts, chain and tenant decryption verified; vault ciphertext restored and decrypted with a test user's recovery key |

Also checked: the service-boundary test (no cross-service imports or database access), refresh-token reuse, OTP brute-force lockout,
rate limits, envelope cross-compatibility, and p95 ≤ 500 ms for non-AI endpoints on
seeded data.

## 13. Decisions log

| # | Decision | By | Date |
|---|---|---|---|
| D1 | New FastAPI codebase in `aalai-platform/` (not the Flask `platform_api`) | Product owner | 2026-12-31 |
| D2 | Built-in login, policy engine and event broker behind adapters (no Keycloak/OPA/Kafka in Phase 1) | Product owner | 2026-12-31 |
| D3 | AALAI will register as a DPDP Consent Manager, so the consent layer is data-blind and the vault end-to-end encrypted | Product owner | 2026-12-31 |
| D4 | Consent Manager and Persistent Intelligence are separate roles; Phase 1 is built first, and Milvus-based Persistent Intelligence follows as its own project | Product owner | 2026-12-31 |
| D5 | Acceptance on localhost with throwaway data (default; the question was not answered) | Builder default | 2026-12-31 |
| D6 | Microservices: one service per spec module (12) plus an API gateway, each with its own database, APIs and the four web apps. This replaces the spec's modular-monolith recommendation. | Product owner | 2026-12-31 |
| D7 | Design approved; implementation authorized | Product owner | 2026-12-31 |

**For counsel (not blocking the build):** does the Consent Manager have to be a
separate company from the AALAI business platform and from AALAI Intelligence, given the
conflict-of-interest rules that cover promoters and directors? The architecture keeps the
Consent Manager separable (§5.2) either way.

## 14. Spec reference

**Core APIs** (the spec's 15, all under `/v1`):
`POST /users/register` · `GET /users/me` · `PATCH /users/me/preferences` ·
`POST /businesses` · `POST /businesses/{id}/branches` · `POST /roles/assign` ·
`POST /consents/request` · `POST /consents/{id}/approve` · `POST /consents/{id}/revoke` ·
`POST /consents/check` · `POST /auth/qr/session` · `POST /auth/qr/approve` ·
`POST /vibe-in/resolve` · `POST /notifications/send` · `GET /audit/events`

`POST /consents/{id}/approve` carries the uploaded encrypted package(s). Data itself moves
only through `GET /consents/{grant}/data`.

**Where this design deliberately differs from the source specs** (the design wins):

| Spec | This design | Why |
|---|---|---|
| Keycloak, OPA, Kafka | Built-in defaults behind adapters | D2 |
| Data vault keys in Vault/KMS | User-held keys for personal data; KMS only for tenant and platform keys | D3: a Consent Manager must not be able to read the data |
| Next.js | Vite + React + TanStack, as in the existing AALAI apps | Builds on existing work; no server rendering needed |
| Flutter mobile app | API only in Phase 1; the user portal stands in for validation | Mobile is outside this build |
| Unversioned paths | `/v1/...` | SDK stability |

The Master Features List and Master Implementation Plan describe the whole platform.
Phase 1 builds only the Phase 1 spec, plus the Consent Manager changes above.

## 15. Delivery order

The spec's checklist order is kept. The audit and outbox *cores* come first, because
every later module writes to them.

1. Repo, environments, source specs committed, the `aalai_common` service framework, the
   gateway, the `events` and `audit` services, `dev.sh`, and the CI workflow
2. Identity and authentication
3. Multi-tenancy
4. User and business profiles (account data, business data)
5. Roles and authorization
6. Consent Manager and the end-to-end vault, including the envelope format in both SDKs.
   This is the largest step.
7. Universal access and QR login
8. Notifications and full event management
9. AALAI Access and the user, business and admin portals
10. Audit, security and monitoring hardening
11. Integration and security test suite, backup/restore test, docs and SDK
12. *(After acceptance)* Integrate the existing AALAI applications

## 16. Ground left ready for Persistent Intelligence (Phase 2)

Phase 1 builds none of the memory itself. It leaves these ready:
- **AALAI Intelligence** registers as a first-party *application* identity with its own
  encryption key pair and a `platform` trust level. It still needs user consent like any
  requester.
- **The purpose catalog** includes `aalai.intelligence.memory` (with the fields it may ask
  for, its maximum duration and its retention), so the consent notice exists from day one.
- **Events** carry metadata only: `consent.granted`, `consent.revoked`, `consent.expired`,
  `consent.data_shared`, `vault.section_updated`, `identity.deleted`. AALAI Intelligence
  subscribes to them: it fetches new packages, and **erases memories on revocation or
  deletion**.
- **Ongoing grants** re-share updated fields automatically (§7.3 step 5), so memory stays
  current without AALAI Intelligence ever reading the vault directly.
- **Local stack checked for Phase 2:** Milvus Lite runs embedded without Docker, and
  Ollama with `nomic-embed-text` is running on this machine.

## 17. Left to the builder

These are the builder's to decide:
- exact columns and indexes;
- library choices (WebAuthn, TOTP, JOSE, QR rendering, OTel packages);
- worker intervals;
- template wording;
- UI layout and component structure;
- seed and demo data;
- GitHub Actions details;
- the error-code catalog;
- local file locations for the object store and server master key (outside the repo,
  git-ignored).
