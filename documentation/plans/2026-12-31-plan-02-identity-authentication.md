# AALAI Platform, Plan 2: Identity and Authentication

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps
> use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A person can register with a mobile number or email, sign in passwordless (OTP,
passkey, QR login), add TOTP as a second factor, recover the account, manage sessions and
devices, and sign in to registered applications through OIDC with the same AALAI ID and
DID everywhere. Agents get an identity and client credentials with zero permissions.

**Architecture:** Two new services built with `aalai_common.app.create_service`:
- `identity` (8101, PF-01) owns *who someone is*: identities, DIDs and DID documents,
  verified email/mobile identifiers (encrypted at rest, looked up by blind index), devices,
  verifiable credentials, the Digital Identity Card, applications and agents, external
  links and pseudonym secrets. It calls no other domain service.
- `authentication` (8102, PF-02) owns *proving it*: OTP, passkeys, TOTP, recovery codes,
  sessions, access and refresh tokens, JWKS and OIDC discovery, QR login, recovery and the
  OIDC provider. It calls `identity` over signed internal HTTP and writes the
  session-revocation set every service already checks.

Both write audit records through their outbox; Plan 1's events and audit services carry
them to the chain.

**Tech Stack:** Plan 1's stack, plus `webauthn>=3.1` (passkeys) and `pyotp>=2.9` (TOTP).
JOSE work uses PyJWT + cryptography, already installed.

**Spec:** `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`
(§5.2, §5.3, §5.5, §6, §7.5, §8.1, §10 and §12 apply). Builds on Plan 1
(`documentation/plans/2026-12-31-plan-01-foundation.md`) and its ledger rulings.

## Global Constraints

- Everything in Plan 1's Global Constraints still applies: Python 3.10; `aalaipf_`
  databases only, never dropped; tests on throwaway Postgres/Redis only; ports
  (identity **8101**/9101, authentication **8102**/9102); `/v1` public, `/internal/v1`
  internal; the error envelope; CloudEvents with no personal values; service JWTs; ID
  prefixes; AALAI branding only; commits in `aalai-platform` only, never pushed, ending
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Passwordless only.** First factors: OTP (mobile or email), passkey, QR login. TOTP is
  an optional second factor. A passkey counts as MFA on its own.
- **Access tokens** (Plan 1 Task 5 ruling, unchanged): ES256 JWT with a `kid`, **600 s**,
  `iss` = `settings.auth_issuer`, `aud` = `"aalai-platform"`, claims `sub`, `iat`, `exp`,
  `jti`, `aalai_kind`, `sid` (**always present**, so every token is revocable), `scope`
  (space-separated, omitted if empty), `client_id` + `azp`, `act.sub`, `amr`.
- `amr` values: `otp`, `passkey`, `totp`, `recovery_code`, `qr`, `recovery`, `mfa`.
  `mfa` is present only after passkey, or OTP + TOTP/recovery code.
- **Refresh tokens:** 32 random bytes, base64url, stored as SHA-256, rotated on every use,
  30-day idle lifetime, sessions end after 90 days. Presenting an already-rotated token
  within **5 s** of its rotation → 409 with no new tokens (two tabs racing); later →
  **the whole session is revoked**.
- **OTP:** 6 digits, stored as HMAC in Redis, **300 s** TTL, **5** attempts. **QR login
  session:** **120 s**. **Authorization code:** 60 s, single use.
- **Session revocation:** `SessionRevocations(shared_kv).revoke(sid, ttl_s=900)` (key
  `aalai:shared:auth:rev:sid:<sid>`), written only by `authentication`, **before** the
  database change, so a failure can only over-revoke.
- **No personal values** (email, mobile, name, OTP codes, TOTP secrets, recovery codes,
  refresh tokens) in JWT claims, id_tokens, VCs, event data, audit details or logs.
- **No account enumeration:** a response never reveals whether an identifier has an
  account, except to someone who has just proved control of it with an OTP.
- Browser apps: refresh token as cookie `aalai_rt`, `HttpOnly; SameSite=Strict;
  Path=/v1/auth/token`, `Secure` unless `env` is `dev`/`test`. Opt-in per request with
  `"refresh_delivery": "cookie"`; default is the response body (mobile, server clients).
- Keys (all under git-ignored `var/keys/`, created once with mode 0600, never
  overwritten): server master key `master.key`; token signing keys
  `authentication/token-signing/*.key.pem`; platform DID key
  `identity/platform-did.key.pem`.
- **Public URLs come from settings, never from request headers** (`auth_issuer`,
  `public_base_url`, `id_domain`, `access_app_url`): discovery, redirects, DID documents
  and NFC URIs cannot be steered by a forged `Host` or `X-Forwarded-*` header.
- Plan 1's final-review fixes apply: platform-wide reads only through
  `uow.platform_unit_of_work` (audited); `/internal/` denials are audited with the calling
  service as actor; the broker delivers per subscriber in order and never drops events
  during an outage; a database-rejected value (e.g. a NUL character) is 422 `invalid_input`.
- **A person's AALAI ID in an audit record** is only ever `actor_id` or `on_behalf_of`
  (stored in the erasable `audit_personal` table, Task 0) or `subject_pseudonym`; never
  `resource_id` or `details`. `identity` computes `subject_pseudonym` locally for records
  about a person (it holds the pseudonym secrets).
- Field-level encryption and blind indexes use keys derived from the master key with a
  per-purpose label (Task 1). Labels used: `identity:identifier:v1`,
  `identity:identifier-index:v1`, `authentication:otp:v1`, `authentication:totp:v1`,
  `authentication:recovery-code:v1`; added during Task 8: `authentication:otp-destination:v1`
  (destination encryption), `authentication:otp-index:v1` (blind indexes of destinations and
  client IPs for limits) and `authentication:dev-inbox:v1` (the dev inbox).

## Decision: audit rows keep personal fields in an erasable side table (approved 2026-12-31)

Plan 1's chain stored `actor_id`, `on_behalf_of`, IP and user agent inside append-only,
hash-chained rows, so an erased person would stay linkable (spec §5.5 and §8.2 say audit
logs are kept "under pseudonym only"). Chosen option C: from Task 0 on, the audit service
moves those four fields into `audit_personal`, an ordinary table, and the chain hashes a
salted digest of them instead. The chain still verifies end to end, "my activity" still
works, and erasure (an `identity.deleted` event, or the 1-year IP retention of Plan 10)
deletes the side rows, leaving only unlinkable rows behind. Rejected: A (keep as is: an
erased person stays linkable) and B (pseudonym at write time: every audited request would
need `identity`, and "my activity" would need `audit` to call `identity`, against §5.3).

Known remaining copies, for Plan 10 retention: the `audit.recorded` events in the events
log and each service's published outbox rows also hold these fields; Plan 10 purges
delivered transport copies.

## Deviations from the design (decided in this plan; confirm when reviewing)

| Design says | This plan | Why |
|---|---|---|
| §6: `identity_credentials` holds email, mobile, passkey, TOTP and recovery codes | `identity_credentials` holds email/mobile only. Passkeys, TOTP and recovery codes are `authenticators` in `authentication` | Secrets stay in the service that verifies them; no TOTP secret ever crosses the network |
| §6: dependents (`guardian`, `family_delegate`) in PF-01 | Moved to Plan 4 | `user-profile` owns `dependents` (§8.3) and the age-18 claim hands over vault keys (Plan 6) |
| §6: business verification issues a VC | VC issuing is built here; the business-approval trigger comes with Plan 4 | Businesses are registered in Plan 4 |
| §10: `security_events` table and workflow | This plan emits `security.detected` events (kind, severity, no personal values); Plan 10 stores and works them | Keeps audit hardening in one plan |
| §10: OTP and new-device messages go through notifications | `OtpSender` adapter with a dev-inbox driver; Plan 8 adds the notifications driver | Notifications arrive in Plan 8 |
| §7.5: sign-in consent screen, `userinfo` packages | `userinfo` returns `sub` and `aalai_did` only | The Consent Manager arrives in Plan 6 |
| Global error envelope | `/v1/oauth/token` errors use the RFC 6749 shape `{"error", "error_description", "request_id"}` | Standard OIDC client libraries parse that shape |

## Review Focus

1. **Account enumeration.** OTP send, passkey login options, recovery and QR sessions
   return identical shapes and status codes for known and unknown identifiers. Pinned in
   Task 8 (`test_send_is_identical_for_known_and_unknown_destinations`), Task 9
   (`test_login_options_reveal_no_accounts`) and Task 12
   (`test_recovery_failures_are_uniform_and_rate_limited`).
2. **One person, many spellings.** `+91 98765 43210`, `09876543210`, `9876543210` and
   `0091-98765-43210` are one identity; so are `User@Example.COM ` and
   `user@example.com`. Pinned in Task 3 (`test_create_with_identifier_and_lookup_by_any_spelling`)
   and Task 8 (`test_destination_spellings_share_limits_and_identity`).
3. **Double redemption.** Racing refreshes, a twice-redeemed auth code, and two polls of
   an approved QR session each issue tokens exactly once. Pinned in Task 7
   (`test_concurrent_refresh_exactly_one_succeeds`), Task 13
   (`test_code_second_redemption_revokes_first_session`) and Task 11
   (`test_concurrent_poll_issues_once`).
4. **Revocation reaches every service.** After logout, session revoke, device revoke or
   recovery, the next request to *any* service with the old access token gets 401. Pinned
   in Task 14 (`test_logout_denies_next_request_everywhere`,
   `test_device_revocation_signs_out_that_device`).
5. **Redis outage.** OTP, QR, MFA and revocation all depend on Redis. With it down they
   return a clean 503 and never accept a credential or skip a revocation check. Pinned in
   Task 1 (`test_revocation_store_down_is_503`), Task 7
   (`test_session_revocation_when_kv_down_is_503_and_db_untouched`) and Task 8
   (`test_otp_store_down_is_503`).

---

## File structure

```
services/audit/
  migrations/0002_personal_fields.sql   aalai_audit/{chain,api,main}.py (modified)
  tests/test_personal_fields.py         scripts/verify_audit_chain.py (modified)
services/identity/
  pyproject.toml   migrations/0001_identity.sql … 0004_clients.sql
  aalai_identity/  __init__.py settings.py main.py did.py repo.py identifiers.py devices.py
                   vc.py card.py clients.py api.py internal_api.py
  tests/           conftest.py test_identities.py test_identifiers.py test_devices.py
                   test_credentials_card.py test_clients.py
services/authentication/
  pyproject.toml   migrations/0001_sessions.sql … 0004_qr.sql
  aalai_authentication/ __init__.py settings.py main.py keys.py tokens.py sessions.py
                   responses.py identity_client.py otp.py senders.py passkeys.py totp.py
                   mfa.py qr.py recovery.py oidc.py
                   api_sessions.py api_otp.py api_passkeys.py api_mfa.py api_qr.py
                   api_recovery.py api_oidc.py wellknown.py
  tests/           conftest.py fake_identity.py soft_authenticator.py test_sessions.py
                   test_otp.py test_passkeys.py test_mfa.py test_qr.py test_recovery.py
                   test_oidc.py
shared/python/aalai_common/aalai_common/  keys.py identifiers.py (new); access.py, app.py,
                   tokens.py (modified)
tests/test_service_boundaries.py   tests/e2e/test_identity_auth.py
```

In every task, "Step 2–4: FAIL → implement → PASS" means: run the task's new tests
(expected: FAIL, because the module, route or behaviour is missing), implement the task's
Interfaces, rerun them (expected: PASS), then run the whole suite `.venv/bin/pytest -q`
(expected: all pass) before the commit step.

Each service follows Plan 1's layout: `__init__.py` defines `__version__`, `SERVICE_NAME`
and `MIGRATIONS_DIR`; `main.py` has `build_app(settings, *, kv=None, ...)` and `main()`;
tests build the app on `pg.create_database()` + `apply_migrations` with `MemoryKV`.

---

### Task 0: Audit: personal fields in an erasable side table

**Files:**
- Create: `services/audit/migrations/0002_personal_fields.sql`,
  `services/audit/tests/test_personal_fields.py`
- Modify: `services/audit/aalai_audit/chain.py`, `services/audit/aalai_audit/api.py`,
  `services/audit/aalai_audit/main.py`, `scripts/verify_audit_chain.py`,
  `services/audit/tests/test_audit_service.py` (only where a test reads personal columns
  from `audit_events` directly)

**Interfaces:**
- Consumes: Plan 1's chain (`append`, `verify_chain`, `canonical_hash`, `GENESIS`,
  `LOCK_KEY`), `AuditRecord` (unchanged for producers), `subscriber_router` handlers.
- Produces:
  - Migration: `alter table audit_events add column personal_digest char(64)`; table
    `audit_personal(seq bigint primary key references audit_events (seq), salt bytea not
    null, actor_id text, on_behalf_of text, ip text, user_agent text, created_at timestamptz
    not null default now())` with indexes `(actor_id, seq)` and `(on_behalf_of, seq)`. No
    append-only trigger on it. Existing rows are untouched (the trigger forbids it).
  - `PERSONAL_FIELDS = ("actor_id", "on_behalf_of", "ip", "user_agent")`.
  - `personal_digest(salt: bytes, values: dict) -> str`: HMAC-SHA256 with key `salt` over
    `json.dumps({f: values.get(f) for f in PERSONAL_FIELDS}, sort_keys=True,
    separators=(",", ":"))`, hex.
  - `append(conn, record) -> int | None` (same signature): draws a 32-byte salt, writes the
    `audit_events` row with the four fields NULL and `personal_digest` set, then the
    `audit_personal` row, in the same transaction under the existing advisory lock.
  - The hashed record is the stored row: the four fields are `null` in it, and the key
    `personal_digest` is included **only when the column is not null**, so rows written
    before this task (raw fields, no digest) still verify unchanged.
  - `verify_chain(conn, start_seq=1, batch=1000)` keeps its return shape and algorithm over
    stored rows. New `verify_personal(conn) -> tuple[bool, int, int | None]`: for every
    `audit_personal` row, the digest of its values with its salt equals the chain row's
    `personal_digest`; `(ok, checked, first bad seq)`.
  - `GET /internal/v1/audit/verify` → `{"ok", "checked", "first_bad_seq", "personal_ok",
    "personal_checked", "personal_first_bad_seq"}`; `ok` is the chain result only.
    `scripts/verify_audit_chain.py` prints the same keys and exits 1 if either check fails.
  - `GET /v1/audit/events` (SELF) returns the same item shape as before. It finds rows
    where `audit_personal.actor_id = sub`, plus legacy rows (`personal_digest is null`)
    where `audit_events.actor_id = sub`, and fills the four fields from the side table.
  - Event handler `identity.deleted` (data `{"identity_id"}`; `event.source` must be
    `identity`, else 422 `source_mismatch`): deletes every `audit_personal` row whose
    `actor_id` or `on_behalf_of` equals the identity, and appends an audit record
    `audit.personal_fields.erased` with `details {"rows": n}` and **no identity id**.
    Subscriptions become `["audit.recorded", "identity.deleted"]`.

- [ ] **Step 1: Write failing tests** in `test_personal_fields.py`:
  - `test_chain_rows_hold_no_personal_fields`: after ingesting a record with actor, IP,
    user agent and on-behalf-of, the `audit_events` row has all four NULL and a 64-char
    `personal_digest`; `audit_personal` holds the values;
  - `test_chain_and_personal_digests_verify`: `verify_chain` and `verify_personal` both
    `ok`;
  - `test_tampered_personal_row_detected`: `update audit_personal set ip = '6.6.6.6'` →
    `verify_personal` returns `(False, _, seq)`, and `verify_chain` is still ok;
  - `test_identity_deleted_erases_side_rows_and_chain_still_verifies`: rows of person X
    (as actor and as on-behalf-of) are gone; rows of person Y remain; `verify_chain` ok;
    no column of `audit_events` or `audit_personal` contains X;
  - `test_identity_deleted_from_another_service_rejected` (422 `source_mismatch`);
  - `test_my_activity_reads_from_side_table_and_is_empty_after_erasure`;
  - `test_legacy_rows_without_digest_still_verify_and_list`: a row inserted the Plan 1
    way (raw fields, hash without `personal_digest`) verifies and appears in "my
    activity";
  - `test_verify_endpoint_and_script_report_personal_check`;
  - `test_subscribes_to_identity_deleted`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/audit -q`).
- [ ] **Step 5:** Commit `feat(audit): personal fields in an erasable side table`.

---

### Task 1: Shared: account-data crypto, identifier rules, settings classes, fail-closed checks

**Files:**
- Create: `aalai_common/keys.py`, `aalai_common/identifiers.py`,
  `aalai_common/tests/test_keys.py`, `aalai_common/tests/test_identifiers.py`
- Modify: `aalai_common/app.py`, `aalai_common/access.py`, `aalai_common/tokens.py`,
  `aalai_common/config.py`, `aalai_common/tests/test_app.py`, `aalai_common/tests/test_tokens.py`

**Interfaces:**
- Produces:
  - `LocalKeyManager.load_or_create(path: Path) -> LocalKeyManager`: 32 random bytes,
    file mode 0600, never overwritten. `.derive(purpose: str) -> bytes`: HKDF-SHA256, 32
    bytes, `salt=b"aalai-platform-v1"`, `info=purpose.encode()`.
  - `FieldCipher(key: bytes)`: `.encrypt(plaintext: str, *, aad: str) -> str` (AES-256-GCM,
    random 12-byte nonce, output `"v1." + base64url(nonce + ciphertext)`) and
    `.decrypt(token: str, *, aad: str) -> str`, which raises `ValueError` on a wrong key,
    a wrong `aad` or tampering.
  - `blind_index(key: bytes, value: str) -> str`: HMAC-SHA256 hex.
  - `ServiceSettings.master_key_path` property = `keys_dir / "master.key"`.
  - `normalize_identifier(type: Literal["email", "mobile"], value: str) -> str`, raising
    `ValueError`:
    - email: strip, lowercase, `^[^@\s]+@[^@\s]+\.[^@\s]+$`, at most 254 characters;
    - mobile: drop spaces, `-`, `(`, `)`, `.`; a leading `00` becomes `+`; 10 digits
      starting 6–9 become `+91…`; `0` + 10 such digits become `+91…`; the result must match
      `^\+[1-9]\d{7,14}$`.
  - `mask_identifier(type, normalized) -> str`: `r***@example.com`, `+91******3210`.
  - `load_settings(service_name, settings_cls=ServiceSettings)` and
    `serve(service_name, build_app, settings_cls=ServiceSettings)`.
  - `AccessClass.PLATFORM` now raises `Forbidden("mfa_required")` before the authz check
    when `"mfa"` is not in `principal.amr`.
  - `SessionRevocations.is_revoked` / `.revoke` raise
    `ServiceUnavailable("session_store_unavailable")` when the KV raises.

- [ ] **Step 1: Write failing tests**:
  - `test_field_cipher_roundtrip_and_aad_binding`: decrypting with another `aad` raises;
  - `test_field_cipher_rejects_tampering_and_wrong_key`;
  - `test_blind_index_is_stable_and_key_dependent`;
  - `test_key_manager_creates_once_with_0600_and_never_overwrites`;
  - `test_derive_separates_purposes`: `derive("a") != derive("b")`, both 32 bytes;
  - `test_normalize_mobile_variants`: the four Review Focus 2 spellings →
    `"+919876543210"`; `"+1 415 555 0100"` → `"+14155550100"`; `"12345"`, `"+0123456789"`
    and `"abc"` raise;
  - `test_normalize_email`: `" User@Example.COM "` → `"user@example.com"`; `"a@b"` raises;
  - `test_mask_identifier`;
  - `test_platform_route_requires_mfa_amr`: a token with `amr=["otp"]` → 403
    `mfa_required` even when `StaticAuthz` would allow; `amr=["otp","totp","mfa"]` → 200;
  - `test_revocation_store_down_is_503`: a KV whose `get` raises → a SELF route returns
    503 `session_store_unavailable`, never 200 or 500;
  - `test_load_settings_uses_settings_cls`.
- [ ] **Step 2–4:** FAIL → implement → PASS. Run `.venv/bin/pytest shared -q`; also the
  full suite (the PLATFORM change touches Plan 1 tests).
- [ ] **Step 5:** Commit `feat(common): field encryption, identifier rules, MFA for platform routes`.

---

### Task 2: Identity service: identities, DIDs, DID documents, pseudonyms

**Files:**
- Create: `services/identity/pyproject.toml`, `migrations/0001_identity.sql`,
  `aalai_identity/{__init__,settings,main,did,repo,api,internal_api}.py`,
  `tests/conftest.py`, `tests/test_identities.py`
- Modify: `gateway/aalai_gateway/routes.py` (add `/.well-known/did.json` → identity),
  `gateway/tests/test_gateway.py`

**Interfaces:**
- Consumes: `create_service`, `access`, `unit_of_work`, `LocalKeyManager` (Task 1).
- Produces:
  - `IdentitySettings(ServiceSettings)`: `id_domain: str = "localhost%3A8100"` (env
    `AALAI_ID_DOMAIN`), `public_base_url: str = "http://localhost:8100"`.
  - Tables: `identities(id text pk, kind text check in ('user','business','agent',
    'application'), did text unique not null, status text check in ('active','suspended',
    'deletion_requested','deleted') default 'active', encryption_jwk jsonb, created_at,
    updated_at)`; `pseudonym_secrets(identity_id text pk references identities, secret bytea
    not null)`.
  - `PlatformDid(keys_dir, id_domain)`: DID `did:web:<id_domain>`, ES256 key at
    `keys_dir/identity/platform-did.key.pem`, `.document() -> dict` with verification
    method `#vc-1` (publicKeyJwk) in `assertionMethod`, `.sign(payload: dict, typ: str)
    -> str`.
  - User/business DID: `did:web:<id_domain>:id:<ulid>` (the AALAI ID without its prefix).
  - `GET /.well-known/did.json` (PUBLIC) → the platform DID document.
  - `GET /id/{ulid}/did.json` (PUBLIC) → `{"@context": ["https://www.w3.org/ns/did/v1"],
    "id": did, "keyAgreement": [...]}` (the encryption key once set); unknown → 404;
    `deleted` → 410.
  - `pseudonym(conn, identity_id) -> str | None` in `repo.py`: HMAC-SHA256(secret,
    identity_id) hex; every audit record identity writes about a person sets
    `subject_pseudonym` with it and leaves `resource_id` empty.
  - `POST /internal/v1/identities` (INTERNAL, services `authentication`,
    `business-profile`) `{"kind"}` → 201 `{"id", "did", "kind"}`. Creates the pseudonym
    secret in the same transaction. Emits `user.registered` `{"identity_id"}` for users,
    else `identity.created` `{"identity_id", "kind"}`. Audit `identity.created`
    (`subject_pseudonym` set, no identity id in the record).
  - `GET /internal/v1/identities/{id}` (INTERNAL) → `{"id", "kind", "did", "status"}`.
  - `POST /internal/v1/pseudonyms:compute` (INTERNAL) `{"identity_ids": [≤100]}` →
    `{"pseudonyms": {id: hex | null}}` = HMAC-SHA256(secret, id); null if unknown.
  - `GET /v1/identity/me` (SELF) → `{"id", "kind", "did", "status", "created_at"}`
    (Tasks 3–4 add fields).
  - `PUT /v1/identity/me/encryption-key` (SELF) `{"jwk"}`: a public P-256 JWK (`kty`
    EC, `crv` P-256, `x`, `y`, no `d`), else 422 `invalid_key`. Audit
    `identity.encryption_key.set`.

- [ ] **Step 1: Write failing tests**:
  - `test_create_user_identity_has_did_web_and_emits_user_registered`: the outbox has
    `user.registered` with data exactly `{"identity_id": id}`;
  - `test_platform_did_document_and_identity_did_document`;
  - `test_did_document_unknown_404_and_deleted_410`;
  - `test_pseudonym_is_hmac_of_secret_stable_and_per_identity`;
  - `test_identity_audit_records_use_pseudonym_not_id`: the `identity.created` record's
    `subject_pseudonym` equals the computed pseudonym, and the new id appears nowhere in
    it;
  - `test_internal_create_only_from_allowed_services`: `probe` → 403, no token → 401;
  - `test_me_requires_token_and_returns_own_identity`;
  - `test_encryption_key_set_and_published`;
  - `test_encryption_key_rejects_private_or_wrong_curve`;
  - `test_platform_did_key_created_once_with_0600`;
  - gateway: `resolve("/.well-known/did.json") == "identity"`;
  - `test_all_routes_classified`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/identity gateway -q`).
- [ ] **Step 5:** Commit `feat(identity): identities, DIDs and pseudonyms`.

---

### Task 3: Identity: verified email and mobile identifiers

**Files:**
- Create: `migrations/0002_identifiers.sql`, `aalai_identity/identifiers.py`,
  `tests/test_identifiers.py`
- Modify: `aalai_identity/{internal_api,api}.py`

**Interfaces:**
- Consumes: `normalize_identifier`, `mask_identifier`, `FieldCipher`, `blind_index`.
- Produces:
  - Table `identity_credentials(id text pk 'idc_', identity_id fk, type text check in
    ('email','mobile'), value_enc text not null, blind_index text not null, verified_at
    timestamptz not null, is_primary bool not null, created_at, unique(type, blind_index))`.
    Encryption: `FieldCipher(derive("identity:identifier:v1"))` with
    `aad = f"{identity_id}:{type}"`. Index: `blind_index(derive("identity:identifier-index:v1"),
    f"{type}:{normalized}")`.
  - `POST /internal/v1/identities` also accepts `"identifier": {"type", "value"}`
    (authentication only): identity + credential in one transaction; 409
    `identifier_taken`; 422 `invalid_identifier`.
  - `POST /internal/v1/identifiers:lookup` (INTERNAL, `authentication`) `{"type",
    "value"}` → `{"identity_id", "status"}` or 404.
  - `POST /internal/v1/identities/{id}/identifiers` (INTERNAL, `authentication`) `{"type",
    "value"}` → 201 `{"credential_id"}`; the same identity again → 200 (idempotent);
    another identity → 409 `identifier_taken`.
  - `GET /v1/identity/me` adds `"identifiers": [{"id", "type", "masked", "verified_at",
    "is_primary"}]`.
  - `DELETE /v1/identity/me/identifiers/{id}` (SELF): the last one → 409
    `last_identifier`; another identity's → 404. Audit `identity.identifier.removed`
    (details `{"type"}` only). *(Changed by the final review: removing an identifier is a
    factor change, so the public route is now `DELETE /v1/auth/identifiers/{id}` in
    `authentication`, behind `guard_factor_setup`, calling an INTERNAL identity endpoint
    that only `authentication` may call. The 409/404 rules and the audit are unchanged.)*

- [ ] **Step 1: Write failing tests**:
  - `test_create_with_identifier_and_lookup_by_any_spelling` (Review Focus 2);
  - `test_identifier_taken_409`;
  - `test_identifier_stored_encrypted_not_plaintext`: no row in any table contains
    `9876543210` or `user@example.com`;
  - `test_me_shows_masked_identifiers_only`;
  - `test_add_identifier_idempotent_and_conflict`;
  - `test_remove_last_identifier_rejected_and_other_identity_404`;
  - `test_lookup_requires_authentication_service_token`;
  - `test_audit_details_carry_no_identifier_values`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(identity): encrypted verified identifiers`.

---

### Task 4: Identity: devices and external identity links

**Files:**
- Create: `migrations/0003_devices_links.sql`, `aalai_identity/devices.py`,
  `tests/test_devices.py`
- Modify: `aalai_identity/{internal_api,api}.py`

**Interfaces:**
- Produces:
  - Table `devices(id text pk 'dev_', identity_id fk, name text, platform text,
    user_agent text, token_hash text unique not null, created_at, last_seen_at,
    revoked_at)`.
  - `POST /internal/v1/identities/{id}/devices:touch` (INTERNAL, `authentication`)
    `{"device_token"?, "name"?, "platform"?, "user_agent"?}` →
    `{"device_id", "new": bool, "device_token"?}`. The token (32 random bytes,
    base64url, stored as SHA-256) is returned **only** when the device is new. A token
    that is unknown, revoked or belongs to another identity → a new device. A new device
    emits `device.registered` `{"identity_id", "device_id"}`.
  - `GET /v1/identity/me/devices` (SELF) → `[{"id", "name", "platform", "created_at",
    "last_seen_at"}]` (active only).
  - `DELETE /v1/identity/me/devices/{id}` (SELF) → 204; emits `device.revoked`
    `{"identity_id", "device_id"}`; audit `identity.device.revoked`; another identity's
    → 404.
  - Table `external_identity_links(system text, external_id text, identity_id fk,
    created_at, primary key(system, external_id))`.
  - `POST /internal/v1/external-links:link` (INTERNAL) `{"system", "external_id",
    "identity_id"}` → 200; mapped to a different identity → 409 `already_linked`.
    `POST /internal/v1/external-links:resolve` `{"system", "external_id"}` →
    `{"identity_id"}` or 404. *(Changed during execution: the ids travel in the body, never
    in the URL, so they stay out of access logs and may contain `/`.)*

- [ ] **Step 1: Write failing tests**:
  - `test_touch_new_device_returns_token_once_and_emits_device_registered`;
  - `test_touch_known_device_updates_last_seen_without_token`;
  - `test_foreign_or_revoked_device_token_becomes_new_device`;
  - `test_list_and_revoke_own_device_emits_device_revoked`;
  - `test_cannot_revoke_another_identitys_device`;
  - `test_external_link_idempotent_and_conflict`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(identity): devices and external identity links`.

---

### Task 5: Identity: verifiable credentials and the Digital Identity Card

**Files:**
- Create: `aalai_identity/{vc,card}.py`, `tests/test_credentials_card.py`
- Modify: `aalai_identity/api.py`

**Interfaces:**
- Consumes: `PlatformDid` (Task 2), identifiers (Task 3).
- Produces:
  - `issue_vc(did: PlatformDid, subject_did: str, vc_type: str, claims: dict,
    valid_days: int = 365, now: datetime | None = None) -> str`: VC-JWT, header
    `{"alg": "ES256", "kid": "<platform did>#vc-1", "typ": "JWT"}`, payload `iss` =
    platform DID, `sub` = subject DID, `nbf`, `exp`, `jti` = `urn:aalai:vc:<ulid>`, `vc` =
    `{"@context": ["https://www.w3.org/2018/credentials/v1"], "type":
    ["VerifiableCredential", vc_type], "credentialSubject": {"id": subject_did, **claims}}`.
  - `verify_vc(did: PlatformDid, token: str) -> dict` → the payload, or `ValueError`.
  - `GET /v1/identity/me/credentials` (SELF) → `{"credentials": [vc-jwt]}`: one
    `AalaiVerifiedContact` per verified identifier, claims `{"contactType", "verifiedAt"}`
    and **no contact value**.
  - `POST /v1/identity/credentials:verify` (PUBLIC) `{"credential"}` → `{"valid",
    "type", "subject", "issuer", "expires_at", "reason"}`.
  - `GET /v1/identity/me/card` (SELF) → `{"aalai_id", "did", "kind", "verified":
    ["email", "mobile"], "issued_at", "qr_payload", "nfc_uri"}`. `qr_payload`: a JWT
    signed by the platform DID key, `typ` `"aalai-card+jwt"`, 300 s, claims `iss`, `sub`
    (DID), `aalai_id`, `verified`, `jti`, and **no `aud`** (so it can never pass as an
    access token). `nfc_uri` = `f"{public_base_url}/v1/identity/card:verify?t={qr_payload}"`
    (an NDEF URI record).
  - `POST /v1/identity/card:verify` (PUBLIC) `{"payload"}` → `{"valid": true, "aalai_id",
    "did", "kind", "verified", "expires_at"}`, or `{"valid": false, "reason":
    "expired"|"invalid"|"identity_inactive"}`.

- [ ] **Step 1: Write failing tests**:
  - `test_vc_for_each_verified_identifier_without_values`;
  - `test_vc_verifies_and_tampering_fails`;
  - `test_vc_signed_by_another_key_rejected`;
  - `test_card_payload_verifies_and_expires_after_300s` (controllable clock);
  - `test_card_for_suspended_identity_invalid`;
  - `test_card_payload_rejected_as_access_token`: aalai_common `TokenVerifier` refuses it;
  - `test_nfc_uri_carries_payload`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(identity): verifiable credentials and identity card`.

---

### Task 6: Identity: applications and agents

**Files:**
- Create: `migrations/0004_clients.sql`, `aalai_identity/clients.py`, `tests/test_clients.py`
- Modify: `aalai_identity/{api,internal_api,did}.py`

**Interfaces:**
- Produces:
  - `did_key_from_jwk(jwk: dict) -> str`: P-256 did:key = `"did:key:z"` + base58btc(
    `b"\x80\x24"` + compressed point). Always starts `did:key:zDn`.
  - Tables `applications(id text pk references identities, owner_id text not null, name,
    client_type text check in ('public','confidential'), redirect_uris text[] not null,
    jwks jsonb, trust_level text check in ('unverified','verified','platform') default
    'unverified', created_at)` and `agents(id text pk references identities, owner_id,
    name, description, signing_jwk jsonb not null, created_at)`.
  - `POST /v1/applications` (SELF) `{"name", "client_type", "redirect_uris", "jwk"?}` →
    201 `{"client_id", "did", "trust_level": "unverified"}`. Redirect URIs: absolute, no
    fragment, `https://…` or `http://localhost[:port]…` / `http://127.0.0.1[:port]…`.
    `confidential` needs `jwk` (its `private_key_jwt` key). DID: did:key from `jwk` if
    given, else did:web.
  - Proof of possession (ruled during execution): a `jwk` (applications) or `signing_jwk`
    (agents) comes with `key_proof`, a compact JWS signed by that key, header `alg` ES256,
    `typ` `aalai-key-proof+jwt`, payload `aud` = the platform DID, `sub` = the registering
    user's AALAI ID, `purpose` `application`|`agent`, integer `iat` within [now−300 s,
    now+60 s]; any failure → 422 `invalid_key_proof`. A key belongs to one identity
    (409 `key_in_use`). Only a direct user (`kind` user, no `act`) registers or reads
    applications and agents (403 `user_required`).
  - `GET /v1/applications` and `GET /v1/applications/{id}` (SELF): the owner's only
    (others → 404).
  - `POST /v1/agents` (SELF) `{"name", "description", "signing_jwk", "encryption_jwk",
    "key_proof"}` → 201 `{"agent_id", "did" (did:key from signing_jwk), "permissions": []}`;
    the encryption key goes to `identities.encryption_jwk`. `GET /v1/agents` and
    `GET /v1/agents/{id}` (SELF): the owner's only (others → 404).
  - `GET /internal/v1/clients/{client_id}` (INTERNAL, `authentication`) → `{"client_id",
    "kind": "application"|"agent", "client_type", "redirect_uris", "jwks": [jwk],
    "trust_level", "status", "name"}`; 404 if unknown.

- [ ] **Step 1: Write failing tests**:
  - `test_did_key_roundtrip_and_prefix`: decoding gives back the same public point;
  - `test_register_public_app_redirect_uri_rules`: `http://evil.example/cb`,
    `https://a.example/cb#x` and `/relative` → 422;
  - `test_register_confidential_app_requires_jwk`;
  - `test_agent_gets_did_key_and_zero_permissions`;
  - `test_cannot_read_another_owners_application`;
  - `test_internal_client_lookup_only_for_authentication`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(identity): applications and agents`.

---

### Task 7: Authentication core: signing keys, JWKS, sessions, refresh rotation

**Files:**
- Create: `services/authentication/pyproject.toml`, `migrations/0001_sessions.sql`,
  `aalai_authentication/{__init__,settings,main,keys,tokens,sessions,responses,identity_client,api_sessions,wellknown}.py`,
  `tests/{conftest,fake_identity,test_sessions}.py`

**Interfaces:**
- Consumes: `SessionRevocations`, `TokenVerifier`, `JwksCache`, `create_service`, the
  identity internal API (Tasks 2–6).
- Produces:
  - `AuthSettings(ServiceSettings)`: `access_token_ttl_s=600`,
    `refresh_idle_ttl_s=2592000`, `session_max_age_s=7776000`, `refresh_reuse_grace_s=5`,
    `otp_ttl_s=300`, `otp_max_attempts=5`, `qr_ttl_s=120`, `webauthn_rp_id="localhost"`,
    `webauthn_rp_name="AALAI"`, `webauthn_origins` (= the gateway's portal origins),
    `access_app_url="http://localhost:3100"`, `cookie_secure: bool | None = None` (None
    → `env == "prod"`), `dev_inbox: bool | None = None` (None → `env != "prod"`).
  - `TokenKeys.load_or_create(dir: Path)`: every `*.key.pem` there; `kid` = RFC 7638
    thumbprint; `.jwks()` lists them all. The newest file signs, but a newly added file
    signs only once it is older than 330 s (300 s JWKS cache + 30 s refetch interval), so
    every service has seen the key before it meets a token signed with it. The first key,
    created at first start, signs at once.
  - `TokenIssuer(keys, issuer, ttl_s, clock)`: `.access_token(*, sub, kind, sid,
    scopes=(), client_id=None, act=None, amr=()) -> str` with the Global Constraints
    claims.
  - `build_app` passes `verifier=TokenVerifier(issuer, "aalai-platform",
    JwksCache(lambda: keys.jwks()), SessionRevocations(shared_kv))`, so authentication
    verifies its own tokens without HTTP.
  - `DeviceInfo(BaseModel)`: `device_token: str | None`, `name: str | None`,
    `platform: str | None`, `user_agent: str | None` (the `"device"` object of every login
    request; `user_agent` defaults to the request's).
  - `Rotation(BaseModel)`: `session_id`, `identity_id`, `kind`, `client_id`, `amr`,
    `refresh_token` (the new one), `device_id`; `rotate` raises `Unauthorized` /
    `Conflict` as listed under `POST /v1/auth/token`.
  - `IdentityClient` protocol, `HttpIdentityClient(ServiceClient)` and, in tests,
    `FakeIdentity` with the same methods: `create_identity(kind, identifier=None)`,
    `lookup(type, value) -> dict | None`, `add_identifier(identity_id, type, value)`,
    `touch_device(identity_id, device: DeviceInfo) -> dict`, `get_identity(id)`,
    `get_client(client_id) -> dict | None`. A 5xx from identity → 503
    `identity_unavailable`.
  - Tables `sessions(id text pk 'ses_', identity_id, device_id, client_id, amr text[],
    ip, user_agent, created_at, last_seen_at, expires_at, revoked_at, revoke_reason)`,
    `refresh_tokens(id text pk 'rft_', session_id fk, token_hash text unique,
    parent_id, created_at, expires_at, rotated_at, revoked_at)`, `login_events(id 'lge_',
    identity_id, method, result, reason, device_id, ip, user_agent, occurred_at)`.
  - `sessions.py`: `start_session(uow, *, identity_id, device_id, amr, client_id, ip,
    user_agent, now) -> tuple[str, str]` (session id, refresh token);
    `rotate(uow, refresh_token, *, client_id, now) -> Rotation` (`SELECT … FOR UPDATE` on
    the token row); `revoke_session(uow, revocations, session_id, reason)` (KV first, then
    the row; emits `session.revoked` `{"session_id", "identity_id", "reason"}`).
  - `responses.py`: `token_response(*, access_token, refresh_token, session_id,
    expires_in, delivery: Literal["body", "cookie"], settings) -> JSONResponse`. Body:
    `{"access_token", "token_type": "Bearer", "expires_in", "session_id",
    "refresh_token"?}`; cookie mode sets `aalai_rt` as in Global Constraints and leaves
    `refresh_token` out of the body. Every login flow in Tasks 8–13 returns through it.
  - Routes:
    - `GET /.well-known/jwks.json`, `GET /.well-known/openid-configuration` (PUBLIC).
      Discovery: `issuer`, `authorization_endpoint` = issuer + `/v1/oauth/authorize`,
      `token_endpoint` = issuer + `/v1/oauth/token`, `userinfo_endpoint`, `jwks_uri`,
      `response_types_supported: ["code"]`, `grant_types_supported:
      ["authorization_code", "refresh_token", "client_credentials"]`,
      `code_challenge_methods_supported: ["S256"]`, `subject_types_supported:
      ["public"]`, `id_token_signing_alg_values_supported: ["ES256"]`,
      `token_endpoint_auth_methods_supported: ["none", "private_key_jwt"]`,
      `scopes_supported: ["openid"]`, `claims_supported: ["sub", "aalai_did"]`.
    - `POST /v1/auth/token` (PUBLIC) `{"refresh_token"?}` or the `aalai_rt` cookie →
      `token_response` (cookie in → cookie out). Unknown or expired → 401
      `invalid_refresh_token`; rotated within the grace → 409
      `refresh_token_already_rotated`; later reuse → session revoked, `security.detected`
      `{"kind": "refresh_token_reuse", "severity": "high", "session_id"}`, 401
      `refresh_token_reused`.
    - `POST /v1/auth/logout` (SELF): revokes the token's `sid`, clears the cookie.
    - `GET /v1/auth/sessions` (SELF): own live sessions with `current: bool`.
    - `DELETE /v1/auth/sessions/{id}` (SELF; others' → 404) and
      `POST /v1/auth/sessions:revoke-all` (SELF) `{"except_current": true}`.
  - Event handler `device.revoked` → revoke that device's sessions (subscription
    `["device.revoked"]`).
  - Background `SessionSweeper.run_once(now) -> int` every 60 s: past `expires_at`, or
    no refresh within `refresh_idle_ttl_s` → revoked with reason `expired`, emits
    `session.expired`.
  - Audit actions: `auth.token.refreshed`, `auth.refresh_token.reused` (denied),
    `auth.logout`, `auth.session.revoked`; one `login_events` row per login attempt in
    later tasks.

- [ ] **Step 1: Write failing tests**:
  - `test_jwks_and_discovery_published`;
  - `test_access_token_verifies_with_platform_verifier`: aalai_common `TokenVerifier` →
    `Principal(sub, kind, sid, amr)` as issued;
  - `test_access_token_has_no_personal_claims`: only the Global Constraints claim names;
  - `test_refresh_rotates_and_old_token_within_grace_is_409`;
  - `test_refresh_reuse_after_grace_revokes_session_and_raises_security_event`;
  - `test_concurrent_refresh_exactly_one_succeeds` (Review Focus 3): 10 threads, one
    200, the rest 409;
  - `test_logout_revokes_and_next_request_401`;
  - `test_list_and_revoke_own_sessions_only`;
  - `test_device_revoked_event_revokes_that_devices_sessions`;
  - `test_sweeper_expires_idle_and_old_sessions_and_emits_session_expired`;
  - `test_cookie_delivery_sets_httponly_strict_cookie_and_refreshes_from_it`;
  - `test_session_revocation_when_kv_down_is_503_and_db_untouched` (Review Focus 5);
  - `test_session_actions_are_audited`;
  - `test_all_routes_classified`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/authentication -q`).
- [ ] **Step 5:** Commit `feat(authentication): signing keys, sessions and refresh rotation`.

---

### Task 8: OTP sign-in, registration and adding identifiers

**Files:**
- Create: `aalai_authentication/{otp,senders,api_otp}.py`, `tests/test_otp.py`
- Modify: `aalai_authentication/main.py`

**Interfaces:**
- Consumes: `IdentityClient`, `start_session`, `token_response`, `normalize_identifier`,
  `FieldCipher`, `blind_index`.
- Produces:
  - `OtpSender` protocol `send(channel, destination, code, purpose) -> None`;
    `DevInboxSender(kv)` keeps the last 10 codes per destination for 1 h. Startup fails
    in `prod` while the sender is the dev inbox.
  - `OtpStore(kv, cipher, index_key, clock)`: `issue(channel, destination, purpose) ->
    (otp_id, code)` and `verify(otp_id, code, purpose) -> OtpClaim(channel,
    destination)`. KV `otp:<otp_id>` holds the HMAC of the code, the purpose, the
    attempt count and the destination encrypted with `aad = otp_id`, TTL 300 s. Codes
    compare in constant time; success deletes the entry; the 5th failure deletes it.
  - Limits (429 `rate_limited`, `Retry-After`): per destination 5 sends / 15 min plus a
    30 s resend cooldown; per IP 30 sends / hour. *(Changed by the final review: the
    5 / 15 min budget and the cooldown count per (destination, client IP), so one IP
    cannot starve a person's sign-in; a cross-IP cap of 30 sends per destination per hour
    remains and raises `security.detected` `otp_flood` (high).)* 10 failed codes for one destination
    from one client IP in an hour → that IP is locked out of that destination for 15
    minutes (429 `otp_locked`; ruled during execution so nobody can lock someone else
    out). 10 failures for one destination from all IPs → `security.detected` `{"kind":
    "otp_lockout", "severity": "medium"}`, without a lock. Destinations are keyed by blind
    index of the normalized value. A successful verify wins a single-use marker first, and
    attempts are an atomic counter.
  - `POST /v1/auth/otp/send` (PUBLIC) `{"channel": "mobile"|"email", "destination",
    "purpose": "signin"|"add_identifier"|"recovery"}` → 202 `{"otp_id", "expires_in": 300,
    "resend_after": 30}`, **identical whether or not an account exists**.
  - `POST /v1/auth/otp/verify` (PUBLIC) `{"otp_id", "code", "device"?,
    "refresh_delivery"?}` (purpose `signin`):
    - an existing account → `touch_device` → `token_response`, `amr ["otp"]`; Task 10
      inserts the MFA step here;
    - no account → 200 `{"status": "registration_required", "registration_token"}`
      (opaque, KV, 10 min, single use, bound to the verified destination).
  - `POST /v1/users/register` (PUBLIC) `{"registration_token", "accept_terms": true,
    "device"?, "refresh_delivery"?}` → 201 `{"aalai_id", "did", ...token_response
    body}`; taken meanwhile → 409 `identifier_taken`.
  - `POST /v1/auth/identifiers` (SELF) `{"otp_id", "code"}` (purpose `add_identifier`)
    → `add_identifier` on identity.
  - `POST /v1/auth/dev/inbox` `{"destination"}` (PUBLIC; a body, since query strings
    reach access logs), mounted only when `dev_inbox` is on.
  - New device on any login → `security.detected` `{"kind": "new_device_login",
    "severity": "low"}`.
  - Audit actions: `auth.otp.sent` (details `{"channel", "purpose"}`), `auth.otp.failed`,
    `auth.login.succeeded` / `auth.login.failed` (details `{"method"}`),
    `auth.user.registered`, `auth.identifier.added`.

- [ ] **Step 1: Write failing tests**:
  - `test_send_is_identical_for_known_and_unknown_destinations` (Review Focus 1);
  - `test_code_is_6_digits_and_kv_holds_no_plain_code_or_destination`;
  - `test_otp_expires_after_300s`;
  - `test_five_wrong_codes_kill_the_otp`;
  - `test_destination_lockout_after_10_failures_raises_security_event`;
  - `test_send_limits_per_destination_and_ip_with_cooldown`;
  - `test_signin_existing_account_gets_tokens_with_amr_otp_and_login_event`;
  - `test_signin_unknown_destination_gets_registration_token`;
  - `test_register_creates_identity_and_tokens_and_token_is_single_use`;
  - `test_register_identifier_taken_409`;
  - `test_destination_spellings_share_limits_and_identity` (Review Focus 2);
  - `test_add_identifier_requires_otp_for_that_destination`;
  - `test_no_code_or_destination_in_logs_outbox_or_audit` (caplog + `event_outbox` scan);
  - `test_dev_inbox_absent_in_prod`;
  - `test_otp_store_down_is_503` (Review Focus 5);
  - `test_new_device_login_raises_security_event`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(authentication): OTP sign-in and registration`.

---

### Task 9: Passkeys (WebAuthn)

**Files:**
- Create: `migrations/0002_authenticators.sql`, `aalai_authentication/{passkeys,api_passkeys}.py`,
  `tests/{soft_authenticator,test_passkeys}.py`
- Modify: `requirements-dev.txt` and `services/authentication/pyproject.toml` (`webauthn>=3.1`)

**Interfaces:**
- Produces:
  - Table `authenticators(id text pk 'atr_', identity_id, type text check in
    ('passkey','totp','recovery_code'), name, credential_id bytea unique, public_key
    bytea, sign_count bigint, transports text[], secret_enc text, code_hash text,
    last_used_step bigint, created_at, confirmed_at, last_used_at, revoked_at)`.
  - `POST /v1/auth/passkeys/register/options` (SELF) → creation options: RP from
    settings; `user.id` = the AALAI ID bytes, `user.name` = `user.displayName` =
    `"AALAI account"` (no personal data); resident key and user verification required;
    attestation `none`; existing credentials excluded. Challenge in KV for 300 s.
  - `POST /v1/auth/passkeys/register/verify` (SELF) `{"credential", "name"?}` → 201
    `{"authenticator_id"}`. Audit `auth.passkey.registered`.
  - `POST /v1/auth/passkeys/login/options` (PUBLIC) → `{"challenge_id", "options"}` with
    an empty `allowCredentials` (discoverable credentials, so no identifier is asked).
  - `POST /v1/auth/passkeys/login/verify` (PUBLIC) `{"challenge_id", "credential",
    "device"?, "refresh_delivery"?}` → `token_response`, `amr ["passkey", "mfa"]`. The
    challenge is deleted on first use, success or not. Unknown credential, bad signature
    and sign-count regression all → 401 `passkey_invalid`.
  - `GET /v1/auth/authenticators` (SELF) → passkeys, TOTP status, recovery codes left;
    `DELETE /v1/auth/authenticators/{id}` (SELF).
  - Test helper `SoftAuthenticator(rp_id, origin)`: `.create(options) -> dict`
    (attestation `none`, a COSE EC2 P-256 key) and `.get(options, *, sign_count=None,
    origin=None) -> dict`.

- [ ] **Step 1: Write failing tests**:
  - `test_register_and_login_with_passkey_amr_includes_mfa`;
  - `test_login_options_reveal_no_accounts` (Review Focus 1);
  - `test_wrong_origin_and_wrong_rp_id_rejected`;
  - `test_challenge_is_single_use`;
  - `test_unknown_credential_and_bad_signature_same_401`;
  - `test_sign_count_regression_rejected`;
  - `test_user_verification_required`;
  - `test_delete_passkey_then_login_fails`;
  - `test_passkey_actions_audited_and_login_event_written`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(authentication): passkeys`.

---

### Task 10: TOTP, MFA step-up and recovery codes

**Files:**
- Create: `aalai_authentication/{totp,mfa,api_mfa}.py`, `tests/test_mfa.py`
- Modify: `aalai_authentication/api_otp.py`; `requirements-dev.txt` and the
  authentication `pyproject.toml` (`pyotp>=2.9`)

**Interfaces:**
- Produces:
  - `POST /v1/auth/totp/enroll` (SELF) → `{"authenticator_id", "secret", "otpauth_uri"}`
    (`otpauth://totp/AALAI:<aalai_id>?secret=…&issuer=AALAI`). The secret is stored
    encrypted (`aad` = authenticator id); a new enrolment replaces an unconfirmed one.
  - `POST /v1/auth/totp/confirm` (SELF) `{"code"}`. Window ±1 step (30 s). A time step
    already used is rejected (`last_used_step`).
  - When an identity has confirmed TOTP, `POST /v1/auth/otp/verify` returns 200
    `{"status": "mfa_required", "mfa_token", "methods": ["totp", "recovery_code"]}`
    instead of tokens (KV, 300 s, 5 attempts, bound to identity, device and first-factor
    amr).
  - `POST /v1/auth/mfa/verify` (PUBLIC) `{"mfa_token", "method", "code", "device"?,
    "refresh_delivery"?}` → `token_response`, amr `["otp", "totp", "mfa"]` or `["otp",
    "recovery_code", "mfa"]`.
  - `POST /v1/auth/recovery-codes` (SELF) → `{"codes": [10 × "XXXXX-XXXXX"]}` (base32,
    50 bits each), shown once, stored as HMAC with `derive("authentication:recovery-code:v1")`.
    Regenerating revokes the old set. Each code works once.
  - Audit actions: `auth.totp.enrolled`, `auth.totp.confirmed`, `auth.mfa.succeeded`,
    `auth.mfa.failed`, `auth.recovery_codes.generated`.

- [ ] **Step 1: Write failing tests**:
  - `test_totp_enroll_confirm_and_secret_encrypted_at_rest`;
  - `test_totp_code_replay_rejected`;
  - `test_otp_login_with_totp_requires_mfa_step`;
  - `test_mfa_token_five_attempts_then_dead`;
  - `test_recovery_code_as_second_factor_works_once`;
  - `test_regenerating_recovery_codes_revokes_old_set`;
  - `test_mfa_token_gives_access_to_platform_route`: OTP-only token → 403 `mfa_required`
    on a PLATFORM probe route; the token after MFA → allowed (`StaticAuthz`);
  - `test_mfa_actions_audited`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(authentication): TOTP and MFA step-up`.

---

### Task 11: QR login

**Files:**
- Create: `migrations/0003_qr.sql`, `aalai_authentication/{qr,api_qr}.py`, `tests/test_qr.py`

**Interfaces:**
- Produces:
  - Table `qr_sessions(id text pk 'qrs_', nonce_hash, poll_secret_hash, status text check
    in ('pending','approved','denied','consumed','expired'), client_id, requester_ip,
    requester_user_agent, created_at, expires_at, approved_by, approver_session_id,
    issued_session_id, decided_at, consumed_at)`.
  - `POST /v1/auth/qr/session` (PUBLIC) `{"client_id"?}` → 201 `{"qr_session_id",
    "nonce", "poll_secret", "qr_payload", "expires_in": 120}`. `qr_payload` is a JWS
    signed with the current token key, `typ` `"aalai-qr+jwt"`, `aud` `"aalai-qr"`, claims
    `qrs`, `nonce`, `exp`, so it can never pass as an access token.
  - `POST /v1/auth/qr/inspect` (SELF) `{"qr_payload"}` → `{"qr_session_id", "app",
    "browser", "ip", "created_at", "expires_at"}`. `app` is the client name or `"AALAI
    Access"`; `browser` is a short summary of the requester's User-Agent.
  - `POST /v1/auth/qr/approve` (SELF) `{"qr_payload", "decision": "approve"|"deny"}`;
    not pending → 409 `qr_not_pending`; expired → 410 `qr_expired`.
  - `POST /v1/auth/qr/poll` (PUBLIC) `{"qr_session_id", "poll_secret",
    "refresh_delivery"?}` → `{"status": "pending"|"denied"}`; approved → atomically
    `consumed`, a new session for the approver on a browser device (`touch_device` with
    the requester's User-Agent), amr `["qr"]`, `token_response` plus `"status":
    "approved"`; consumed → 410 `qr_consumed`; expired → 410 `qr_expired`; unknown id or
    wrong poll secret → 404 `not_found`.
  - Audit actions: `auth.qr.session_created`, `auth.qr.approved`, `auth.qr.denied`,
    `auth.qr.tokens_issued`.

- [ ] **Step 1: Write failing tests**:
  - `test_qr_full_flow_tokens_issued_once`;
  - `test_qr_expires_after_120s_for_approve_and_poll`;
  - `test_wrong_poll_secret_looks_like_unknown_session`;
  - `test_tampered_or_foreign_qr_payload_rejected`;
  - `test_inspect_shows_requester_context_and_no_secrets`;
  - `test_deny_then_poll_reports_denied`;
  - `test_concurrent_poll_issues_once` (Review Focus 3);
  - `test_qr_payload_rejected_as_access_token`;
  - `test_qr_actions_audited`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(authentication): QR login`.

---

### Task 12: Account recovery

**Files:**
- Create: `aalai_authentication/{recovery,api_recovery}.py`, `tests/test_recovery.py`

**Interfaces:**
- Produces:
  - `POST /v1/auth/recovery/verify` (PUBLIC), either `{"otp_id", "code"}` (an OTP with
    purpose `recovery` sent to a second verified channel), or `{"identifier": {"type",
    "value"}, "recovery_code"}`; plus `"device"?, "refresh_delivery"?`. On success:
    every session of the identity is revoked (reason `account_recovery`); a new session
    with amr `["recovery"]` is issued; `security.detected` `{"kind": "account_recovered",
    "severity": "high"}` is emitted. TOTP is not required (recovery is for lost factors).
    Recovery restores login only; it never touches vault data.
  - Any failure → 401 `recovery_failed`, the same for an unknown identifier, a wrong code
    or a used code. Limits: 5 attempts per identifier per hour, 10 per IP per hour → 429.
  - Audit actions: `auth.recovery.succeeded`, `auth.recovery.failed`.

- [ ] **Step 1: Write failing tests**:
  - `test_recovery_via_second_channel_revokes_all_sessions_and_raises_security_event`;
  - `test_recovery_via_recovery_code_consumes_it`;
  - `test_recovery_failures_are_uniform_and_rate_limited` (Review Focus 1);
  - `test_recovered_session_has_no_mfa_amr`;
  - `test_recovery_audited`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(authentication): account recovery`.

---

### Task 13: OIDC provider and agent client credentials

**Files:**
- Create: `aalai_authentication/{oidc,api_oidc}.py`, `tests/test_oidc.py`

**Interfaces:**
- Consumes: `IdentityClient.get_client`, `get_identity`, `start_session`, `TokenIssuer`.
- Produces:
  - `GET /v1/oauth/authorize` (PUBLIC) → 302 to `access_app_url + "/authorize?" +` the
    original query, so standard clients can start at the discovery endpoint.
  - `POST /v1/oauth/authorize` (SELF; called by AALAI Access with the signed-in user's
    token) `{"client_id", "redirect_uri", "response_type": "code", "scope", "state",
    "nonce"?, "code_challenge", "code_challenge_method": "S256"}` → `{"redirect_to"}` =
    `redirect_uri?code=…&state=…`. The redirect URI must match a registered one exactly;
    PKCE S256 is required. The code (32 random bytes) is kept in KV under its SHA-256 for
    60 s.
  - `POST /v1/oauth/token` (PUBLIC, form-encoded):
    - `authorization_code` (`code`, `redirect_uri`, `client_id`, `code_verifier`, plus
      `client_assertion_type`/`client_assertion` for confidential clients) → a new
      session with `client_id` set, `{"access_token", "id_token", "refresh_token",
      "token_type", "expires_in"}`. A second redemption of the same code → 400
      `invalid_grant` **and** the session from the first redemption is revoked;
    - `refresh_token` (`refresh_token`, `client_id`) → Task 7 rotation; the session's
      `client_id` must match;
    - `client_credentials` (agents and confidential applications, `private_key_jwt`) →
      an access token with `aalai_kind` `agent`/`application`, no scopes, a session row
      (so it is revocable), and no refresh token. The client assertion must have `iss` =
      `sub` = `client_id`, `aud` = the issuer identifier (`settings.auth_issuer`, a single
      string), `exp` ≤ 300 s ahead, and a `jti` not seen before (KV).
      (changed by the Task 13 review ruling: audience-injection defence)
    - Errors: RFC 6749 shape `{"error", "error_description", "request_id"}`, status 400
      (401 `invalid_client`).
  - id_token: ES256, `iss`, `sub` (AALAI ID), `aud` = `client_id`, `azp`, `exp` (600 s),
    `iat`, `auth_time`, `nonce`, `amr`, `sid`, `aalai_did`. No personal claims.
  - `GET /v1/oauth/userinfo` (SELF) → `{"sub", "aalai_did"}`.
  - Audit actions: `auth.oauth.code_issued`, `auth.oauth.token_issued`,
    `auth.oauth.code_replayed` (denied), `auth.client_credentials.issued`.

- [ ] **Step 1: Write failing tests**:
  - `test_auth_code_pkce_flow_and_id_token_claims`;
  - `test_redirect_uri_must_match_exactly`;
  - `test_pkce_required_and_verifier_checked`: `plain` and a wrong verifier → `invalid_grant`;
  - `test_code_second_redemption_revokes_first_session` (Review Focus 3);
  - `test_code_expires_after_60s`;
  - `test_confidential_client_requires_valid_private_key_jwt` (test clients are registered
    with a Task 6 `key_proof`, or through the fake identity client);
  - `test_client_assertion_jti_replay_rejected`;
  - `test_two_apps_get_same_sub_and_did`;
  - `test_agent_client_credentials_token_has_kind_agent_and_no_scopes`;
  - `test_userinfo_returns_only_sub_and_did`;
  - `test_oauth_errors_use_rfc6749_shape`;
  - `test_get_authorize_redirects_to_access_app`;
  - `test_id_token_rejected_as_access_token`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(authentication): OIDC provider and client credentials`.

---

### Task 14: Wiring, service-boundary test, cross-service E2E

**Files:**
- Create: `tests/test_service_boundaries.py`, `tests/e2e/test_identity_auth.py`
- Modify: `scripts/services.conf`, `tests/e2e/conftest.py`, `tests/test_scripts.py`,
  `README.md`, `.github/workflows/ci.yml`, `requirements-dev.txt`

**Interfaces:**
- Produces:
  - `services.conf`: `events`, `audit`, `identity` (8101), `authentication` (8102),
    `gateway`, in that order.
  - E2E `test_register_with_otp_and_read_identity` also checks that the chain rows of
    the new user carry no personal fields (they are in `audit_personal`), and that
    `/internal/v1/audit/verify` reports both checks ok.
  - E2E `platform` fixture: adds `identity` and `authentication` processes and their
    databases, and sets `AALAI_AUTH_ISSUER=http://127.0.0.1:9100` for every process.
  - `test_service_boundaries.py`: an AST scan of every `services/*/aalai_*` and
    `gateway/aalai_gateway` module; each imports only the standard library, third-party
    packages, `aalai_common` and its own package.

- [ ] **Step 1: Write failing tests**:
  - `test_services_import_no_other_service_package`;
  - E2E (marker `e2e`), all through the gateway:
    - `test_register_with_otp_and_read_identity`: send → dev inbox → verify →
      `/v1/users/register` → `/v1/identity/me` shows the masked identifier and the DID;
      the audit chain gets `auth.otp.sent`, `auth.user.registered` and
      `identity.created`, and verifies;
    - `test_logout_denies_next_request_everywhere` (Review Focus 4): after logout,
      `GET /v1/identity/me` → 401 within 1 s;
    - `test_device_revocation_signs_out_that_device` (Review Focus 4): delete a device
      through identity → that device's token → 401 within 10 s (event path);
    - `test_qr_login_end_to_end`;
    - `test_two_applications_get_same_aalai_id_and_did` (§12 cross-application identity);
    - `test_passkey_registration_and_login_through_gateway` (`SoftAuthenticator`, origin
      `http://localhost:3100`).
- [ ] **Step 2:** Run `.venv/bin/pytest -m e2e -v`. Expected: the new tests FAIL.
- [ ] **Step 3:** Wire it up.
- [ ] **Step 4:** Run `.venv/bin/pytest -q` and `.venv/bin/pytest -m e2e -v`. Expected:
  all PASS.
- [ ] **Step 5:** `scripts/dev.sh start && scripts/dev.sh status`. Expected: five services
  up, and `curl -s localhost:8100/readyz` lists identity and authentication as up. Then
  `scripts/dev.sh stop`.
- [ ] **Step 6:** Commit `feat: identity and authentication wired end to end`.

---

## Roadmap changes

- Plan 4 (profiles) also takes **dependents** (`guardian`, `family_delegate`, the
  `GuardianVerifier` adapter) and the business-verification VC trigger.
- Plan 6 (consent) also takes the **sign-in consent screen** and `userinfo` packages.
- Plan 7 (universal access) also takes application **trust-level** administration.
- Plan 8 (notifications) replaces the dev-inbox OTP sender with a notifications driver,
  and sends new-device and recovery alerts.
- Plan 10 (hardening) stores and works `security.detected` events as `security_events`,
  adds GeoIP-free "location" display for QR approval if needed, and the trusted-proxy list
  for the gateway.
