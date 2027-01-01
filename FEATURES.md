# AALAI Platform: Feature List

Platform version: **0.3.0-alpha.7** (history in [CHANGELOG.md](CHANGELOG.md))

## Versioning

- **Platform version** (`VERSION`, Semantic Versioning):
  - The platform MINOR counts merged plans, in merge order: the Nth plan merged to `main` is `0.N.0` (Plan 1 → `0.1.0`, Plan 2 → `0.2.0`, Plan 4a → `0.3.0`).
  - Each reviewed task pushed on a plan's branch is a pre-release `0.N.0-alpha.<n>` of the version that plan will merge as.
  - `1.0.0` is Phase 1 complete.
  - Every release has an annotated git tag `v<version>`.
- **Component versions**: every service and library has its own Semantic Version, kept in `pyproject.toml` and the package's `__version__`.
  - A MINOR bump means new capability.
  - A PATCH bump means a fix.
  - MAJOR stays `0` until the Phase 1 release.
- `tests/test_versions.py` keeps all of these in step.

## API reference

- `documentation/api/API.md` lists every endpoint of the current version: who may call it, and what it does.
- `documentation/api/` also holds a Postman collection and its dev environment, which walk the sign-in and each flow on the dev stack.
- `scripts/build_api_collection.py` builds all three from the code, and `tests/test_api_collection.py` fails when they fall behind it.

## Components

| Component | Feature | Version | Status | Since |
| --- | --- | --- | --- | --- |
| `aalai-common` | Service framework (shared library) | 0.3.1 | Active | 0.1.0 |
| `aalai-gateway` | API gateway (the only public entry point) | 0.3.0 | Active | 0.1.0 |
| `aalai-identity` | PF-01 Identity | 0.8.1 | Core done (Plan 2) | 0.2.0-alpha.1 |
| `aalai-authentication` | PF-02 Authentication | 0.8.0 | Core done (Plan 2) | 0.2.0-alpha.7 |
| `aalai-user-profile` | PF-03 User Profile | 0.5.1 | In progress (Plan 4a) | 0.3.0-alpha.1 |
| `aalai-events` | PF-11 Events | 0.1.0 | Core done | 0.1.0 |
| `aalai-audit` | PF-12 Audit | 0.2.0 | Core done | 0.1.0 |
| `aalai-dev-console` | Dev console (testing UI, dev only) | 0.17.0 | Active, grows each task | 0.2.0-alpha.4 |

Planned components:

| Component | Feature | Plan |
| --- | --- | --- |
| business-profile | PF-04 Business Profile | Plan 4 |
| tenancy | PF-05 Tenancy | later Phase 1 plan |
| authorization | PF-06 Authorization | later Phase 1 plan |
| consent | PF-07 AALAI Consent Manager (data-blind) | Plan 6 |
| data-vault | PF-08 Data Vault | later Phase 1 plan |
| universal-access | PF-09 Universal Access | Plan 7 |
| notifications | PF-10 Notifications | Plan 8 |
| web apps (access, user, business, admin portals) | AALAI web apps | later Phase 1 plan |

## Features

The tag in brackets is the version that added the feature: `[component version · platform version]`.

### Service framework (`aalai-common`)

- `[0.1.0 · 0.1.0]` IDs: a type prefix plus a ULID. Also: a standard error envelope, settings from `AALAI_*` variables, and a key-value store (Redis or in-memory).
- `[0.1.0 · 0.1.0]` One Postgres database per service: a migrations runner, row-level security forced per tenant, and a throwaway test cluster.
- `[0.1.0 · 0.1.0]` Signed service-to-service calls: ES256 service JWTs that live 60 s, and a registry of service keys.
- `[0.1.0 · 0.1.0]` User access-token verification: a cached key set (JWKS) that keeps the last good keys when a fetch fails, and session revocation.
- `[0.1.0 · 0.1.0]` Events and audit:
  - a transactional outbox with a relay;
  - CloudEvents 1.0;
  - an idempotent inbox;
  - a unit of work;
  - audit records.
- `[0.1.0 · 0.1.0]` Access classes: PUBLIC, SELF, TENANT, CONSENT, PLATFORM and INTERNAL. Also: request-audit middleware and a service app factory.
- `[0.2.0 · 0.2.0-alpha.1]` Account-data encryption:
  - a master key with keys derived per purpose (HKDF);
  - key files created once with mode 0600 and never overwritten, safe when several services start at once;
  - AES-GCM field encryption;
  - blind indexes for lookups.
- `[0.2.0 · 0.2.0-alpha.1]` Email and mobile rules: different spellings of one identifier are normalised to one form, and identifiers can be masked for display.
- `[0.2.1 · 0.2.0-alpha.3]` Calls between services no longer write request URLs to the log: the `httpx` and `httpcore` loggers are set to WARNING.
- `[0.2.0 · 0.2.0-alpha.1]` Platform routes require MFA. If the session store is down, requests fail closed with 503 rather than skipping the revocation check.
- `[0.3.0 · 0.2.0-alpha.13]` A person's token held by an application is refused on SELF, TENANT and PLATFORM routes (403 `user_required`) unless the route opts in with `application_tokens=True`.
- `[0.3.1 · 0.2.0]` Mobile numbers written with the trunk zero after `+91` (`+91 0 …`, `+91 (0) …`, `0091 0 …`) are the same identity; a `+91` number must be 10 digits starting 6–9.

### API gateway (`aalai-gateway`)

- `[0.1.0 · 0.1.0]` One public entry point: the longest matching path prefix decides which service gets a request, and internal APIs are blocked however the path is spelled.
- `[0.1.0 · 0.1.0]` Header handling: headers that clients could spoof are stripped or overwritten, and the client IP comes from the socket peer.
- `[0.2.0 · 0.2.0-alpha.1]` `/.well-known/did.json` is routed to identity.
- `[0.2.1 · 0.3.0-alpha.4]` The unused `/v1/dependents` route is gone. Dependents are under `/v1/users/me/dependents`, which goes to user-profile.
- `[0.3.0 · 0.3.0-alpha.7]` The two rate limits are settings: `AALAI_GATEWAY_RATE_LIMIT_ALL` (every request, default 300 a minute per client IP) and `AALAI_GATEWAY_RATE_LIMIT_OTP` (paths under `/v1/auth/otp`, default 20). Outside prod they can be changed; in prod a changed value stops the gateway from starting.

### PF-01 Identity (`aalai-identity`)

- `[0.1.0 · 0.2.0-alpha.1]` AALAI IDs for users (`usr_`) and businesses (`biz_`), each with a `did:web` DID.
- `[0.1.0 · 0.2.0-alpha.1]` DID documents: the platform document at `/.well-known/did.json`, and one per identity at `/id/{ulid}/did.json`. An unknown identity returns 404; a deleted one returns 410.
- `[0.1.0 · 0.2.0-alpha.1]` A pseudonym per identity, so audit records and other services never need the AALAI ID itself.
- `[0.1.0 · 0.2.0-alpha.1]` `GET /v1/identity/me`, and publishing a user's public encryption key (P-256).
- `[0.2.0 · 0.2.0-alpha.2]` Verified email and mobile identifiers:
  - encrypted at rest, and found by blind index, never by the plain value;
  - every spelling of one email or mobile maps to the same identity;
  - one identifier belongs to one identity only (409 `identifier_taken`);
  - `/me` lists them masked; a person can remove any but the last;
  - the first one of each type is primary; when it is removed, the oldest remaining one takes over.
- `[0.3.0 · 0.2.0-alpha.3]` Devices:
  - each sign-in registers a device or refreshes a known one;
  - a device token is issued only once, when the device is new, and stored only as a SHA-256 hash;
  - people list their active devices and can revoke them;
  - the events `device.registered` and `device.revoked`.
- `[0.3.0 · 0.2.0-alpha.3]` External identity links: they map a record in another system (Odoo, legacy apps) to an AALAI ID, through `external-links:link` and `:resolve`. The outside ID travels only in request bodies, never in URLs or logs.
- `[0.4.0 · 0.2.0-alpha.5]` Verifiable credentials:
  - `GET /v1/identity/me/credentials` issues one `AalaiVerifiedContact` VC-JWT per verified identifier, signed by the platform DID. It carries the contact type and the date it was verified, never the contact value.
  - `POST /v1/identity/credentials:verify` checks a credential and answers with a reason: `invalid`, `expired`, `not_yet_valid` or `identity_inactive`.
- `[0.4.0 · 0.2.0-alpha.5]` Digital Identity Card:
  - `GET /v1/identity/me/card` returns the AALAI ID, the DID and the verified contact types, with a signed QR payload that lasts 300 s and an NFC URI.
  - The payload has no audience, so it can never pass as an access token.
  - `POST /v1/identity/card:verify` checks a card.
  - Verification accepts only ES256 with the expected `typ`, kid and issuer.
- `[0.5.0 · 0.2.0-alpha.6]` Applications and agents:
  - each is an identity (`app_`, `agt_`) with a DID: the `did:key` of its public key, or a `did:web` for an application without a key;
  - a signed-in person registers and lists their own (`/v1/applications`, `/v1/agents`); agents, applications and delegates cannot;
  - registering a key needs a proof signed with that key, and a key belongs to one identity only;
  - redirect URIs: absolute `https` (plain `http` only for localhost), no fragment or user info, 1 to 10;
  - the authentication service looks clients up through `GET /internal/v1/clients/{id}`.
- `[0.6.0 · 0.2.0-alpha.13]` Tokens issued to an application cannot register or list applications and agents, or use any `/me` route.
- `[0.7.0 · 0.2.0]` Removing an email or mobile goes through authentication (`DELETE /v1/auth/identifiers/{id}`), which calls identity's internal endpoint; identity's public removal route is gone. The last identifier still cannot be removed.
- `[0.8.0 · 0.3.0-alpha.4]` user-profile may create a user identity with no identifier: a guardian's minor, who cannot sign in. The internal identity lookup lists which contact types are verified, never their values.
- `[0.8.1 · 0.3.0-alpha.6]` user-profile may create only user identities: any other kind is refused (403 `service_not_allowed`), and nothing is written.

### Dev console (`aalai-dev-console`, dev only)

- `[0.1.0 · 0.2.0-alpha.4]` A web page for testing the platform at http://127.0.0.1:3199. Start it with `.venv/bin/python -m aalai_dev_console.main` after `scripts/dev.sh start`.
  - It shows service health and versions.
  - It covers identities, identifiers (any spelling), devices, external links, DID documents and pseudonyms, and an audit chain check, plus a raw request form. It keeps a history of calls.
  - It calls internal endpoints with dev service tokens, acting as the service you choose, or with no token to check refusals.
  - Safeguards:
    - it starts only in dev or test, and only on a loopback address;
    - it checks the Host header and accepts only JSON POSTs;
    - it refuses to be shown inside another page, and its content policy keeps out anything that is not its own;
    - it never stores what you type, and it shows responses as plain text.
- `[0.2.0 · 0.2.0-alpha.5]` A "Credentials & card" tab checks a pasted credential or card payload.
  - Sign-in and "my account" pages arrived with Plan 2 Tasks 7–8, and each later task added its own section.
- `[0.3.0 · 0.2.0-alpha.6]` An "Applications & agents" section: client lookup, and a helper that makes a test P-256 key and signs its registration proof in the browser.
- `[0.4.0 · 0.2.0-alpha.7]` A "Sessions & tokens" section: the discovery document, the signing-key set and a refresh form.
- `[0.5.0 · 0.2.0-alpha.8]` Sign in and register with a one-time code from the dev inbox, then use "My account" through the gateway. Tokens live only in the page's memory; refresh and sign out.
- `[0.6.0 · 0.2.0-alpha.9]` A "Passkeys" section: register, sign in, list and remove passkeys. Open the console at http://localhost:3199 for passkeys (the passkey site is `localhost`).
- `[0.7.0 · 0.2.0-alpha.10]` An "MFA" section: enrol and confirm TOTP, generate recovery codes, and the second sign-in step.
- `[0.8.0 · 0.2.0-alpha.11]` A "QR login" section that plays both sides: create and poll as the browser; inspect, approve or deny as the signed-in person.
- `[0.9.0 · 0.2.0-alpha.12]` A "Recovery" section: recover with a recovery code, or by a second channel using the MFA step's token and the dev inbox.
- `[0.10.0 · 0.2.0-alpha.13]` An "OIDC" section: authorize as a test application, exchange the code, call userinfo, and get a client-credentials token with an assertion signed in the browser.
- `[0.11.0 · 0.2.0-alpha.14]` A "What's built" page opens first: every component and delivered feature (from `FEATURES.md`), the planned components, and "Run all checks", which tests the running platform end to end through the gateway with a new `@example.test` person and shows pass or fail for each check.
- `[0.12.0 · 0.2.0]` The Services tab names services that are not built yet ("not built yet (Plan N)") instead of showing them down; "My account" removes identifiers through `/v1/auth/identifiers/{id}`.
- `[0.13.0 · 0.3.0-alpha.1]` A "User profile" tab reads your account through the gateway.
- `[0.14.0 · 0.3.0-alpha.2]` The "User profile" tab edits your account and preferences, and the raw request form can send PATCH. "What's built" checks your account and a preferences edit.
- `[0.15.0 · 0.3.0-alpha.3]` A "Vault sections" tab records a section version, acting as data-vault.
- `[0.16.0 · 0.3.0-alpha.4]` A "Dependents" tab adds, lists and edits a guardian's minors. The guardian needs a verified mobile.
- `[0.17.0 · 0.3.0-alpha.5]` The Dependents tab invites, accepts, lists and ends family delegates. "What's built" makes an invite and cancels it, without showing its code.

### PF-02 Authentication (`aalai-authentication`)

- `[0.1.0 · 0.2.0-alpha.7]` Signing keys and discovery:
  - token signing keys are created once and published at `/.well-known/jwks.json`; a new key signs only after every service has had time to fetch it;
  - OpenID discovery at `/.well-known/openid-configuration`, built from settings only.
- `[0.1.0 · 0.2.0-alpha.7]` Access tokens: ES256, 600 s, `typ` `at+jwt`, always with a session id, never with personal values.
- `[0.1.0 · 0.2.0-alpha.7]` Sessions:
  - refresh tokens rotate on every use and are stored only as SHA-256; sessions last 30 days idle and 90 days at most;
  - a token presented again within 5 s gets 409 (two tabs racing); later, the whole session ends and a high-severity security event is raised;
  - refresh by body, or by the `aalai_rt` cookie (HttpOnly, SameSite=Strict, path `/v1/auth/token`, Secure in production);
  - logout, your own session list, and ending one or all sessions;
  - revocation is written to the shared store before the database, and with the store down the answer is 503, never a skipped check;
  - a revoked device ends its sessions; a sweeper ends expired and idle ones (`session.expired`).
- `[0.2.0 · 0.2.0-alpha.8]` One-time code (OTP) sign-in and registration:
  - by mobile or email; sending a code answers the same whether or not an account exists;
  - every spelling of a number or address is one destination and one identity;
  - 6-digit codes, 300 s, 5 tries; kept only as an HMAC with the destination encrypted;
  - limits per destination and per IP; 10 wrong codes from one IP lock only that IP out of that destination for 15 min, with a security alert;
  - single use even under racing requests; register after a verified code; add another email or mobile with a code;
  - a dev inbox outside production.
- `[0.3.0 · 0.2.0-alpha.9]` Passkeys (WebAuthn):
  - register while signed in; sign in without typing an identifier; a passkey counts as MFA on its own;
  - user verification and resident keys required; the site and origins come from settings; challenges work once;
  - one 401 for every refusal; a counter going backwards is refused; login options reveal no accounts;
  - list and remove your passkeys (`/v1/auth/authenticators`).
- `[0.4.0 · 0.2.0-alpha.10]` Second factor and step-up:
  - TOTP (±30 s, no replay, secret encrypted); after a one-time-code sign-in, an account with TOTP must pass a second step (TOTP or a recovery code) before tokens are issued;
  - recovery codes: 10, single use, shown once, stored as HMACs;
  - 10 wrong second-factor codes per account per hour lock the step for 15 min, with a high-severity alert;
  - managing factors needs MFA once a second factor exists; adding the first one needs a sign-in from the last 10 minutes.
- `[0.5.0 · 0.2.0-alpha.11]` QR login:
  - a browser shows a signed, 120 s QR; a signed-in phone inspects it (app, browser, place) and approves or denies;
  - the browser's poll gets tokens exactly once, even under racing polls; its secret and the nonce are kept only as SHA-256;
  - the new session never outlives the approving one, and nothing is issued if the approver signed out meanwhile;
  - tokens issued to an application are never "the person": they cannot approve QR codes or manage sign-in factors;
  - a QR-started session cannot add a first sign-in factor.
- `[0.6.0 · 0.2.0-alpha.12]` Account recovery:
  - by a second verified channel (a code to a different email or mobile, after the first-factor code) or by a recovery code;
  - every session ends, a new `recovery` session starts and may replace the lost factor, and a high-severity alert is raised;
  - one 401 for every failure, whether or not the account exists; 5 failures per identifier and IP, 10 per IP, per hour;
  - adding an email or mobile needs a recent, non-QR sign-in (and MFA once a second factor exists);
  - recovery codes made in another session stop working when the account gains its first second factor.
- `[0.7.0 · 0.2.0-alpha.13]` OpenID Connect provider:
  - authorization code flow with PKCE (S256 only) at `/v1/oauth/authorize` and `/v1/oauth/token`, and `/v1/oauth/userinfo`; codes work once, and a replayed code ends the session it made;
  - ID tokens (ES256) with `nonce`, `auth_time` and `amr`; the only scope is `openid`; an application's sessions refresh only at `/v1/oauth/token`;
  - client credentials for applications and agents: `private_key_jwt` with `aud` = the issuer, at most 5 minutes, each assertion used once; a 600 s token, no refresh token;
  - a person's token held by an application reaches only userinfo and sign-out: never the person's account, factors, sessions, tenants or platform routes.
- `[0.8.0 · 0.2.0]` Final-review fixes:
  - removing an email or mobile is a factor change (`DELETE /v1/auth/identifiers/{id}`): a recent, non-QR sign-in, and MFA once a second factor exists;
  - a passkey holder without TOTP who signs in by one-time code also gets a recovery-only `mfa_token`, so a lost passkey can be replaced through a second email or mobile;
  - the session that adds an account's first second factor may make recovery codes within 10 minutes;
  - sign-in code limits count per address and client IP, so one network cannot block a person; 30 codes per address per hour across all IPs raises a high-severity alert.

### PF-03 User Profile (`aalai-user-profile`)

- `[0.1.0 · 0.3.0-alpha.1]` A person's account, created once: when identity's `user.registered` arrives, or on the person's first request if that comes first. `GET /v1/users/me` shows the AALAI ID, display name, preferred language and communication preferences (defaults: English; in-app, email and SMS; no quiet hours; no opt-outs). Email and mobile stay with identity.
- `[0.1.0 · 0.3.0-alpha.1]` Account data is encrypted at rest, each row bound to its identity. Only the person themselves may use these routes: a token held by an application, an agent or a delegate gets 403 `user_required`.
- `[0.2.0 · 0.3.0-alpha.2]` Edit your display name and language (`PATCH /v1/users/me`) and your channels, quiet hours and notification opt-outs (`PATCH /v1/users/me/preferences`).
  - Names are checked against spoofing characters but keep the joiners Indic names need; languages are BCP 47 tags; quiet hours need a real time zone.
  - Security notices are always delivered and cannot be opted out of.
  - Simultaneous edits of different fields both survive; an edit that changes nothing sends no `profile.updated`.
- `[0.3.0 · 0.3.0-alpha.3]` Vault-section metadata: data-vault records which section (basic, lifestyle, shopping, location, family) changed and its version (`PUT /internal/v1/vault-sections`). Retries are harmless, an older version is refused, and `vault.section_updated` carries metadata only. `GET /v1/users/me` lists the sections.
- `[0.4.0 · 0.3.0-alpha.4]` Guardians and minors: a guardian with a verified mobile adds a minor (`POST /v1/users/me/dependents`), then lists and edits them. The minor gets a real AALAI ID with no login.
  - A repeated request with the same `Idempotency-Key` adds one child.
  - A guardian can have up to 10 dependents.
  - If identity is down, nothing is written.
  - `dependent.linked` carries IDs only.
- `[0.5.0 · 0.3.0-alpha.5]` Family delegates: an adult invites a delegate (`POST /v1/users/me/delegations`), who accepts with the code (`POST /v1/users/me/delegations:accept`). Both list the link (`GET /v1/users/me/delegations`), and either ends it (`DELETE /v1/users/me/delegations/{id}`).
  - The code is shown once, works once and expires after 72 hours. Only its hash is stored.
  - An unknown, used, cancelled or expired code gets the same 404.
  - Up to 10 delegates and 10 open invites per adult. A refused accept leaves the invite usable.
  - The adult revokes, or the delegate resigns. `dependent.unlinked` carries IDs and the reason only.
  - A delegation gives the delegate no authority yet. Authorization (Plan 3) will define and enforce delegate scopes.
- `[0.5.1 · 0.3.0-alpha.7]` Review fixes:
  - a pasted invite code may have spaces or a newline around it;
  - an account saved before a field existed reads that field's default;
  - identity refusing user-profile's own call gives the person 503 `identity_unavailable`;
  - display names also refuse Hangul fillers, private-use characters, noncharacters and lone surrogates;
  - quiet hours refuse `localtime` and `Factory`;
  - two invalid fields always name the same one;
  - every answer carries `Cache-Control: no-store`.

### PF-11 Events (`aalai-events`)

- `[0.1.0 · 0.1.0]` An event log and subscriptions. Delivery is first-in, first-out per subscriber.
- `[0.1.0 · 0.1.0]` Failure handling: when a subscriber is down, delivery retries forever with backoff. An event the subscriber refuses is dead-lettered after 8 attempts.

### PF-12 Audit (`aalai-audit`)

- `[0.1.0 · 0.1.0]` An append-only audit log, chained by hash, with a verify endpoint and a "my activity" view.
- `[0.2.0 · 0.2.0-alpha.1]` Personal fields (actor, on behalf of, IP, user agent) are kept in a side table that can be erased. When an identity is deleted, those fields are erased and the hash chain still verifies.
