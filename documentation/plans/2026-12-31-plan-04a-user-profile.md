# AALAI Platform, Plan 4a: user-profile (PF-03) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps
> use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A registered person has an AALAI account profile: a display name, a preferred
language, communication-channel preferences, quiet hours and notification opt-outs, all
encrypted at rest, readable and editable at `/v1/users/me`. data-vault (Plan 5) can record
vault-section metadata. A guardian can add a minor, and an adult can choose a family delegate.

**Architecture:** One new service, `user-profile` (8103, PF-03), built with
`aalai_common.app.create_service` the way `services/identity` is. It owns four tables of design
§8.3 (`users`, `user_preferences`, `user_profiles`, `dependents`) and one more,
`delegation_invites`. It creates a person's account row when identity's `user.registered`
event arrives, or on the person's first request, whichever comes first. It calls only
`identity`, over signed internal HTTP: to mint a minor's AALAI ID and to check a guardian.
It emits `profile.updated`, `vault.section_updated`, `dependent.linked` and
`dependent.unlinked` through its outbox, with metadata only. Every write is audited.

**Tech Stack:** Plan 1 and Plan 2's stack. No new dependencies (`zoneinfo` and
`unicodedata` are in the standard library).

**Spec:** `documentation/design/2026-12-31-phase-1-platform-foundation-design.md`. These
sections apply: §5.2, §5.3, §5.5, §5.7, §5.8, §6 (Dependents), §7.5, §7.6, §8.1, §8.3,
§10 and §12. This plan builds on Plan 1, on Plan 2
(`documentation/plans/2026-12-31-plan-02-identity-authentication.md`) and on Plan 2's
rulings (`…-plan-02-identity-authentication-rulings.md`).

## Global Constraints

- Plan 1's and Plan 2's Global Constraints still apply:
  - Python 3.10. Databases are `aalaipf_*`, created and never dropped. Tests use
    throwaway Postgres and Redis only.
  - `/v1` is public and `/internal/v1` is internal. The standard error envelope is used.
  - Events are CloudEvents and carry no personal values. Calls between services use
    service JWTs.
  - ID prefixes, and AALAI branding only.
  - Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Branch and versions.**
  - Work happens on branch `phase1/plan-04a-user-profile`.
  - After each reviewed task, the controller makes the release commit, tags it and pushes.
    The release commit covers `VERSION` `0.3.0-alpha.<n>`, CHANGELOG, the FEATURES feature
    lines and the component version bumps.
  - The plan merges as **v0.3.0**.
  - Implementers touch `FEATURES.md` only where a task says so (Task 1's component row, Task
    6's Versioning text).
- **The new component.**
  - Name `aalai-user-profile` **0.1.0**, directory `services/user-profile`, package
    `aalai_user_profile`.
  - `SERVICE_NAME = "user-profile"`, ports **8103** (dev) and **9103** (e2e). These ports
    are already in `shared/security/services*.json`.
  - Database `aalaipf_user_profile` (`ServiceSettings.db_name` turns `-` into `_`).
- **Access.** Every public user-profile route is `AccessClass.SELF` and goes through
  `direct_user` (Task 1). That dependency answers 403 `user_required` unless all of these
  hold:
  - `principal.kind == "user"`;
  - `principal.sub` is a `usr_` ID;
  - `act` is None;
  - `client_id` is None.

  No route opts in with `application_tokens=True` (Plan 2 ruling 102; design §7.5: without
  a grant an app learns only the AALAI ID and DID).
- **Account data never travels in clear.** This covers display names, languages, channel
  lists, quiet hours and time zones, opt-outs, guardian evidence, invite codes and
  Idempotency-Keys. None of them may appear in:
  - event data or audit `details` (field *names* only);
  - logs, error messages or URL paths.
- **Caching.** *Amended at final review:* every user-profile answer, errors included,
  carries `Cache-Control: no-store`, so no browser or proxy cache keeps account data (X-3).
- **Encryption at rest.**
  - All account data is encrypted with
    `FieldCipher(LocalKeyManager.load_or_create(settings.master_key_path).derive("user-profile:account:v1"))`.
  - The `aad` is `f"users:{identity_id}"` for `users.account_enc` and
    `f"user_preferences:{identity_id}"` for `user_preferences.preferences_enc`.
  - Nothing is looked up by value, so there is no blind index.
- **Audit.**
  - A person's AALAI ID goes only into `actor_id` or `on_behalf_of`, which the audit service
    keeps in the erasable `audit_personal` table. It never goes into `resource_id` or
    `details`.
  - user-profile holds no pseudonym secrets, so its records set no `subject_pseudonym`.
  - Resource IDs are user-profile's own: `dep_…` links and `dli_…` invites.
  - Action names start with `user_profile.`.
- **Events** carry AALAI IDs as identifiers (`identity_id`, `holder_id`, `dependent_id`), as
  Plan 2's `user.registered` and `device.registered` do, plus metadata. Every event handler
  checks `event.source` and answers 422 `source_mismatch` for the wrong source.
- **Calls.**
  - user-profile calls `identity` and no other domain service. Events and audit go through
    the outbox.
  - In internal request bodies, IDs go in the body, never the path (Plan 2 ruling 25).
  - A 5xx or unreachable identity → 503 `identity_unavailable`, and nothing is written.
    *Amended at final review:* so is any other refusal by identity, a 4xx other than the
    404 that `get_identity` reads as no such person. It is logged with identity's status and
    error code only, and identity's code and message never reach the caller (F2/X-5).
- **Validation.** A value the database rejects (a NUL character, for example) is 422
  `invalid_input`. Request bodies use `extra="forbid"`, so a misspelt field is a 422, never
  silently ignored.
- **Console.** Each task adds its own dev-console section (Plan 2 ruling 23).
  - The person's calls go through the gateway with `mine(…)`, with the token held only in
    page memory.
  - Internal calls use the console's "Act as" select.
- **Running the dev stack.** Only the controller runs `scripts/dev.sh` (Plan 2 ruling 107).

## Review Focus

1. **The account must exist exactly once, however the person arrives.** Each of these cases
   must give one account row and one `user_profile.account.created` record, never a 404 or
   a 500:
   - a person who registered before user-profile subscribed, or while it was down (the
     events service delivers only to subscribers that existed when the event was
     published: `aalai_events/repo.py:store_events`);
   - a person who calls `/v1/users/me` before `user.registered` arrives;
   - two first requests racing.

   Pinned in Task 1 by `test_me_creates_the_account_on_first_read_and_audits_once` and
   `test_concurrent_first_reads_create_one_account`.
2. **Lost updates.** Two tabs PATCH different fields at once, and both changes survive. A
   PATCH that changes nothing emits no `profile.updated`. Pinned in Task 2 by
   `test_concurrent_patches_of_different_fields_both_survive` and
   `test_patch_with_same_values_emits_nothing`.
3. **Display names typed by real people, and by attackers.**
   - Refused: bidi overrides, control characters, NUL, lone surrogates, a BOM, a name that
     is only whitespace, and 101 characters.
   - Accepted, with their joiners kept: Indic names that need ZWJ or ZWNJ.
   - Combining sequences are stored in NFC.

   Pinned in Task 2 by `test_display_name_rules`. *Amended at final review:* the refusals
   are P6's wider list as amended, pinned also by `tests/test_display_names.py` (Hangul
   fillers, private-use characters, noncharacters and lone surrogates refused; characters
   newer than Python's Unicode kept).
4. **Double submits and races on links.**
   - A double tap on "add child" with the same `Idempotency-Key` makes one dependent.
   - Several people racing for one invite code make one link.
   - Refused accepts (your own invite, an existing delegate) leave the invite usable.

   Pinned in Task 4 by `test_same_idempotency_key_makes_one_dependent` and
   `test_concurrent_adds_with_one_key_make_one_link`, and in Task 5 by
   `test_concurrent_accepts_make_one_link` and `test_invite_refusals_do_not_consume_it`.
5. **Tokens that are not the person.** Every user-profile route refuses each of these, and
   the refusal is audited:
   - a signed-out token, the next request after sign-out;
   - an application-bound token, an agent token and a delegated (`act`) token.

   Pinned in Task 1 (`test_me_requires_a_direct_user`), Task 5
   (`test_every_public_route_refuses_non_direct_users`, a census of all routes) and Task 6
   (`test_logout_denies_next_request_everywhere`, extended to `/v1/users/me`).

## Decisions in this plan

Each is marked "(planner's call)" and has a one-line reason. The reviewer rules on them.

| # | Decision (planner's call) | Reason |
|---|---|---|
| P1 | The account row is created by the `user.registered` handler, and also lazily by the first request, the first internal section record or the first dependent link. All of these use one idempotent `AccountStore.ensure` | The spec requires the handler (§5.8). Events reach only services already subscribed, so someone registered earlier would otherwise never get an account |
| P2 | `/v1/users/me` does not show the verified mobile or email. Clients read `/v1/identity/me` for them | Identity owns identifiers. A fan-out would let an identity outage break profiles, and would copy masked values into another service's responses and logs |
| P3 | There are two edit routes: `PATCH /v1/users/me` (display name, language) and `PATCH /v1/users/me/preferences` (channels, quiet hours, opt-outs) | This follows PF-03's "basic profile" and "communication profile", and §8.3's `users` and `user_preferences` tables |
| P4 | Account data is stored as two encrypted JSON values, `users.account_enc` and `user_preferences.preferences_enc`, under one key label | §8.1 encrypts all account data. Nothing is searched by value. One purpose gets one key |
| P5 | Defaults: language `en`; channels `["in_app", "email", "sms"]`; quiet hours off; no opt-outs | WhatsApp needs an explicit opt-in under WhatsApp Business policy. Push needs the mobile app, which is not in Phase 1. Marketing already needs a consent grant (§10) |
| P6 | Display-name rules: strip, NFC, 1–100 characters, with at least one letter or digit (L* or N*). Refuse categories Cc, Cs, Co, Zl and Zp, and every Cf character except ZWNJ (U+200C) and ZWJ (U+200D): that covers the bidi controls, U+FEFF, U+200B, U+00AD and U+2060. Refuse the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, and the 66 noncharacters. Keep other unassigned code points (Cn). *Amended at final review:* the plan first listed only Cc, Cs, the bidi controls U+200E, U+200F, U+202A–U+202E and U+2066–U+2069, and U+FEFF; the Task 2 ruling and the final review widened it | Spoofing and log injection are blocked, and a name cannot be blank to the eye (P18 and P25 rely on names to tell people apart), but Malayalam, Kannada and other Indic names that need joiners still work. Cn is kept because Python 3.10 knows Unicode 13: a character assigned since, a new emoji for one, reads as unassigned |
| P7 | Language is a BCP 47 shape, `lang[-Script][-REGION]`, with its case normalised | Plan 8's templates fall back by locale. A closed list would need maintaining |
| P8 | Quiet hours are `{"start", "end", "timezone"}`: `HH:MM` 24-hour, start ≠ end, overnight allowed, and the time zone must be in `zoneinfo.available_timezones()`. *Amended at final review:* less `localtime` (the system's link to the machine's own zone) and `Factory` (IANA's placeholder), which name no place. With no time-zone database that list is empty, and the service refuses to start rather than refuse every time zone | Validated against the system tz database, which is on the dev machine and the CI runner, so no new package and no path tricks |
| P9 | `security` cannot be opted out of (422 `security_always_delivered`). Opt-outs are by category only, not per channel | §10: security always delivers. Per-channel opt-outs are YAGNI |
| P10 | A PATCH that changes nothing answers 200, with no event and no domain audit. The request-level audit still records it | Retries and idempotent clients cost nothing, and subscribers are not woken for nothing |
| P11 | Every public route is direct-user only, and no route takes application tokens | Design §7.5 and Plan 2 rulings 81 and 102. Delegated access arrives with authorization and consent |
| P12 | Audit records set no `subject_pseudonym`. When the person acts, they are the actor. Records started by a service (an event, data-vault) link no person | Follows ruling 36: no identity call in background paths. user-profile rows are erased by Plan 6 |
| P13 | Vault sections are a closed list: `basic`, `lifestyle`, `shopping`, `location`, `family`. data-vault supplies the version. The route is `PUT`, so it is idempotent and `ServiceClient` retries it. An older version → 409. The event carries the version | Section names reach events, so free text could leak values. §8.3 takes the "service profile" from grants. The caller's version makes retries harmless |
| P14 | The public routes live under `/v1/users/me/dependents` and `/v1/users/me/delegations`, which `/v1/users` already routes. The dead `/v1/dependents` → identity gateway prefix is removed | No new gateway table entry is needed. Since Plan 2, identity has no dependents route |
| P15 | A minor is a real AALAI identity of kind `user` with no identifier, so it has no login. user-profile may call `POST /internal/v1/identities`, and `GET /internal/v1/identities/{id}` gains `verified` (types only). *Amended at final review:* user-profile may create only kind `user` identities; any other kind from it is 403 `service_not_allowed`, checked before the kind itself (Task 4 ruling, commit 3ac7e64) | AALAI IDs are minted only by identity. The guardian check needs "has a verified mobile" without the number. Least privilege: a minor is a person |
| P16 | `GuardianVerifier.verify(holder_id, evidence: dict)`. The Phase 1 default is a verified mobile plus `{"method": "self_declaration", "adult": true, "guardian": true}`, and it answers 503 in `prod` | §6. A DigiLocker verifier can pass its own evidence through the same seam. Real children's data needs a real verifier |
| P17 | Plan 4a allows one active guardian per minor and has no route that ends a guardian link | Ending one belongs to the age-18 claim or to deletion (Plan 6). Co-guardians can come later |
| P18 | A dependent's display name is required | So a guardian can tell their dependents apart |
| P19 | `POST /v1/users/me/dependents` takes an optional `Idempotency-Key` (1–200 visible ASCII characters, stored as SHA-256) | A double tap would otherwise make a second minor that nothing can remove before Plan 6. The gateway already allows the header |
| P20 | The server holds no date of birth | §8.1 puts basic details beyond name and language in the vault. The age evidence for the 18 claim belongs to Plan 6 |
| P21 | A family delegate is chosen by invite code: 32 random bytes, 72 h, single use, stored as SHA-256. The signed-in delegate accepts it | Looking someone up by mobile would enumerate accounts. Both people agree. The code is far too strong to guess |
| P22 | A delegation records no scopes in Plan 4a | Authority is scoped and enforced by authorization (Plan 3). A scope list that nothing enforces would mislead |
| P23 | Either side can end a delegation: `revoked` by the adult, `resigned` by the delegate. Open invites can be cancelled | §6: the adult can always revoke |
| P24 | Limits: 10 active dependents, 10 active delegates and 10 open invites per person | Each dependent mints an identity, so the numbers are bounded |
| P25 | Each side of a delegation sees the other's display name | Both chose the link |
| P26 | New events `dependent.linked` and `dependent.unlinked` | Authorization may not call user-profile synchronously (§5.3). *Amended at final review:* nothing replays events today; events reach only the subscribers that exist when they are published, so Plan 3 must backfill the links made before it subscribes (see "Handed to later plans") |
| P27 | The test fake is called `tests/profile_fake_identity.py` | authentication's tests put a module named `fake_identity` on `sys.path`. One pytest run would load the wrong one (a Plan 2 Task 7 minor) |
| P28 | Task 1 adds the FEATURES component row | `tests/test_versions.py` fails for any `pyproject.toml` without one |
| P29 | No row-level security | user-profile has no tenant-owned tables (§5.6), and identity has none either |
| P30 | A read-modify-write takes the row lock (`select … for update`). Limit checks lock the holder's `users` row. *Amended at final review:* with `select … for no key update` (`dependents.lock_holder`), not `for update`. `for update` conflicts with the key-share lock that a foreign-key check takes, and it deadlocked two people accepting each other's invites at once (Task 5 ruling) | This prevents lost updates and over-limit races. `for no key update` still conflicts with itself and with `for update`, so limit checks stay one at a time, and no foreign-key check waits on one |

## Deviations from the design and specs (confirm when reviewing)

| Source says | This plan | Why |
|---|---|---|
| Design §5.1 and §6 list dependents under identity (PF-01); §8.3 lists `dependents` in user-profile | user-profile owns the links; identity only mints the minor's ID | §8.3, and Plan 2's deviation table. The age-18 claim touches vault keys (Plan 6) |
| §8.1 lists "service" among vault data; §8.3 says the service profile comes from grants and links | There is no `service` vault section | §8.3 |
| PF-03 "Basic profile: name, language and contact information" | Contact information stays in identity (P2) | §8.1: verified mobile and email belong to the account service that verifies them |
| PF-03 "Privacy profile" | Not built here | §8.1: consent preferences belong to the Consent Manager (Plan 6) |
| PF-03 "Family profile: authorized family relationships" | Relationships are `dependents` links. Family *details* are the `family` vault section (Plan 5) | §8.1 puts family details in the vault |
| §5.8 catalog | Adds `dependent.linked` and `dependent.unlinked` (P26) | Authorization needs the links |
| §5.8 `vault.section_updated` "(section name only)" | Data `{"identity_id", "section", "version"}` | The version is metadata, not a value. Plan 6's ongoing grants need it |
| The controller's brief: "pseudonyms, never AALAI IDs, in audit and events" | Audit follows it. Events carry `identity_id` as Plan 2's events do | `audit`'s `identity.deleted` handler and every Plan 2 subscriber depend on that |
| The controller's brief: subscribe to `identity.created` | Subscribe to `user.registered` | Identity emits `user.registered` for users. `identity.created` is for businesses, agents and applications |
| The controller's brief: identity's migrations "with RLS forced" | No RLS (P29) | Identity's migrations have none |
| §7.6: a `self` route is "the caller's own data only" | Two SELF routes act on another person's data: `PATCH /v1/users/me/dependents/{link_id}` edits the minor's account, and the delegation routes show the other side's display name (P25). Added at final review (S7) | A minor has no login, so their guardian keeps their account (§6). Each side of a delegation chose the link. Both routes stay direct-user only (P11) |
| §10: audit rows name the person by pseudonym, and in `GET /v1/audit/events` "users see events about themselves" | Under P12 the adult is named on no record when a delegate accepts or resigns, and a minor on none. So when `GET /v1/audit/events` shows events about a person, and not only those the person made as today, an adult still cannot see the delegation changes about them. Added at final review (S7) | P12: user-profile holds no pseudonym secrets, and background paths make no identity call (ruling 36). Handed to Plan 6 and Plan 10 |

---

## File structure

```
services/user-profile/
  pyproject.toml
  migrations/  0001_accounts.sql  0002_vault_sections.sql  0003_dependents.sql  0004_delegation_invites.sql
  aalai_user_profile/
    __init__.py  settings.py  main.py
    principal.py      direct_user
    accounts.py       AccountStore: ensure, read, update_account, update_preferences
    rules.py          value rules: display name, language, channels, quiet hours, opt-outs
    handlers.py       user.registered
    sections.py       vault-section metadata
    identity_client.py  guardians.py  dependents.py  delegations.py
    api.py  api_dependents.py  api_delegations.py  internal_api.py
  tests/  conftest.py  profile_fake_identity.py  test_accounts.py  test_editing.py  test_sections.py
          test_guardians.py  test_dependents.py  test_delegations.py
services/identity/aalai_identity/internal_api.py   (Task 4: one more caller; types in GET)
gateway/aalai_gateway/routes.py                     (Task 4: drop /v1/dependents)
tools/dev-console/aalai_dev_console/{main.py, static/index.html, static/app.js, static/status.js}
scripts/services.conf  tests/test_scripts.py  .github/workflows/ci.yml  FEATURES.md  README.md
tests/test_service_boundaries.py  tests/e2e/{conftest.py, test_identity_auth.py, test_user_profile.py}
```

**Step convention.** In every task, "Step 2–4: FAIL → implement → PASS" means:
1. Run the task's new tests. They are expected to FAIL, because the module, route or
   behaviour is missing.
2. Implement the task's Interfaces.
3. Rerun the new tests. They are expected to PASS.
4. Run the whole suite, `.venv/bin/pytest -q`, before the commit step. Everything must
   pass.

**Test fixture.** `services/user-profile/tests/conftest.py` mirrors identity's. It provides:
- `env`, which builds the app on `pg.create_database()` plus `apply_migrations` with
  `MemoryKV`, a `TestIssuer` verifier and keys in `tmp_path`;
- `user_auth(sub, **claims)` and `service_auth(caller)`;
- `deliver(event, caller="events")`, which POSTs to `/internal/v1/events`.

From Task 4 on, it also passes `identity=ProfileFakeIdentity()`.

---

### Task 1: user-profile service and the account row

**Files:**
- Create:
  - `services/user-profile/pyproject.toml`;
  - `migrations/0001_accounts.sql`;
  - `aalai_user_profile/{__init__,settings,main,principal,accounts,handlers,api}.py`;
  - `tests/{conftest,test_accounts}.py`.
- Modify:
  - `scripts/services.conf` and `tests/test_scripts.py`;
  - `.github/workflows/ci.yml` (add `-e services/user-profile` to the install line);
  - `FEATURES.md` (the component row only);
  - the console: `static/index.html`, `static/app.js` and `tests/test_dev_console.py`.

**Interfaces:**
- Consumes: `create_service`, `serve`, `access`, `unit_of_work`, `LocalKeyManager`,
  `FieldCipher`, `is_valid_id`, `EventHandler` (from `aalai_common.subscriber`).
- Produces:
  - **The package.**
    - `aalai_user_profile/__init__.py`: `__version__ = "0.1.0"`,
      `SERVICE_NAME = "user-profile"`, `MIGRATIONS_DIR`.
    - pyproject: name `aalai-user-profile`, version `0.1.0`, dependencies
      `["aalai-common"]`, packages `aalai_user_profile*`.
  - **Settings and app.**
    - `UserProfileSettings(ServiceSettings)`, with no fields yet.
    - `build_app(settings: UserProfileSettings, *, kv: KV | None = None,
      verifier: TokenVerifier | None = None) -> FastAPI`. Later tasks add optional keyword
      arguments only.
    - `main()` calls `serve(SERVICE_NAME, build_app, UserProfileSettings)`.
    - `create_service(…, event_handlers={"user.registered": …},
      subscriptions=["user.registered"])`.
  - **Tables (0001).**
    - `users(id text primary key, account_enc text not null, created_at timestamptz not null
      default now(), updated_at timestamptz not null default now())`. `id` is the AALAI ID.
    - `user_preferences(identity_id text primary key references users, preferences_enc text
      not null, updated_at timestamptz not null default now())`.
  - **`accounts.py`.**
    - `ACCOUNT_KEY_LABEL = "user-profile:account:v1"`.
    - `DEFAULT_ACCOUNT = {"display_name": None, "preferred_language": "en"}` and
      `DEFAULT_PREFERENCES = {"channels": ["in_app", "email", "sms"], "quiet_hours": None,
      "notification_opt_outs": []}`. The values are JSON, encrypted with the Global
      Constraints `aad`. *Amended at final review:* a stored value is read over these
      defaults, so a row sealed before a field existed reads that field as its default, and
      an edit of it works (D5: later plans add fields).
    - `AccountStore(master_key_path: Path)` has two methods:
      - `.ensure(conn, identity_id: str) -> bool`: two `insert … on conflict do nothing`
        statements; `True` only when this call created the `users` row.
      - `.read(conn, identity_id: str) -> dict | None`: `{"aalai_id", "display_name",
        "preferred_language", "preferences": {"channels", "quiet_hours",
        "notification_opt_outs"}, "created_at", "updated_at"}`. A ciphertext that does not
        decrypt under its `aad` raises `ValueError`.
  - **`principal.py`.** `direct_user(ctx: RequestContext = access(AccessClass.SELF)) ->
    RequestContext`, with the Global Constraints rule. The message is "Only a signed-in
    person may do this".
  - **`handlers.py`.** `user_registered_handler(accounts: AccountStore) -> EventHandler`:
    - `event.source` must be `"identity"`, else 422 `source_mismatch`;
    - `data["identity_id"]` must be a `usr_` ID, else 422 `invalid_user_event`;
    - it calls `ensure`; when the row was created, it audits `user_profile.account.created`
      with details `{"trigger": "user.registered"}` (the actor is the service).
  - **`GET /v1/users/me`** (`direct_user`): in one unit of work it runs `ensure` (and when it
    creates the row, audits `user_profile.account.created` with details
    `{"trigger": "request"}`, the actor being the person), then `read`. The response is the
    `read` dict.
  - **The rule for every later caller of `ensure`.** Whenever `ensure` returns `True`, the
    same unit of work audits `user_profile.account.created` with `{"trigger"}`:
    - `user.registered` for the handler;
    - `request` for the person's own request, in any task;
    - `vault_section` for Task 3;
    - `dependent` for the minor's row in Task 4.
  - **Wiring.**
    - `services.conf` gains `user-profile|8103|aalai_user_profile.main` after
      authentication and before gateway.
    - FEATURES Components row: ``| `aalai-user-profile` | PF-03 User Profile | 0.1.0 | In
      progress (Plan 4a) | 0.3.0-alpha.1 |``. The `user-profile` row leaves "Planned
      components".
  - **Console.** A "User profile" tab (`data-needs-sign-in`) with a form
    `data-call="myAccount"`, and `CALLS.myAccount: () => mine("GET", "/v1/users/me")`.

- [ ] **Step 0:** `.venv/bin/pip install -e services/user-profile`.
- [ ] **Step 1: Write failing tests** in `test_accounts.py`:
  - `test_user_registered_creates_the_account_with_defaults`: deliver
    `make_event("identity", "user.registered", {"identity_id": X})` → 200 and handled;
    `GET /v1/users/me` as X equals the defaults above, with `"aalai_id": X`. There is one
    `user_profile.account.created` record in the outbox with actor type `service` and
    details `{"trigger": "user.registered"}`.
  - `test_user_registered_is_idempotent`:
    - the same event again → `{"handled": []}`;
    - a new event for X → no second row and no second audit.
  - `test_user_registered_from_another_source_rejected`: source `probe` → 422
    `source_mismatch`, and no row.
  - `test_user_registered_without_a_user_id_rejected`: data `{}`,
    `{"identity_id": "biz_…"}` and `{"identity_id": 5}` → 422 `invalid_user_event`.
  - `test_me_creates_the_account_on_first_read_and_audits_once` (Review Focus 1):
    - with no event, GET → 200 with the defaults;
    - the audit has trigger `request` and `actor_id` X;
    - a second GET writes no audit;
    - a later `user.registered` for X is a no-op.
  - `test_concurrent_first_reads_create_one_account` (Review Focus 1): 10 threads GET → all
    200, one `users` row, one created record.
  - `test_me_requires_a_direct_user` (Review Focus 5):
    - no token → 401;
    - `kind="agent"`, `client_id="app_…"`, `act={"sub": "agt_…"}` and `sub="biz_…"` →
      403 `user_required`;
    - a revoked `sid` → 401;
    - each refusal writes a request-audit record with result `denied`, and no `users` row
      is created.
  - `test_account_rows_are_encrypted_and_bound_to_their_identity`:
    - both columns start with `v1.`;
    - after A's `account_enc` is copied into B's row, `AccountStore.read` for B raises
      `ValueError`.
  - `test_me_shows_no_contact_identifiers`: the response keys are exactly the six of `read`.
    *Amended at final review:* seven from Task 3 on, the six of `read` plus `sections`
    (ruling R1), and still no mobile or email.
  - `test_subscribes_to_user_registered`: `app.state.subscriptions == ["user.registered"]`.
  - `test_all_routes_classified`: `unclassified_routes(app) == []`.
  - In `tests/test_scripts.py`:
    - the start-order test becomes
      `test_services_conf_lists_events_audit_identity_authentication_user_profile_gateway_in_start_order`;
    - the migrate-all test also expects `aalaipf_user_profile_test_unit` with table `users`.
  - In the console: `test_user_profile_tab_reads_the_account_through_the_gateway`. It reads
    the "User profile" section's `data-call` names and the `myAccount` line in `app.js`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/user-profile tests/test_scripts.py tools -q`). Also check that `tests/test_versions.py` passes with the new row.
- [ ] **Step 5:** Commit `feat(user-profile): the service and a person's account row`.
- [ ] **Step 6 (controller):** `scripts/dev.sh start user-profile`, then `scripts/dev.sh
  status`. Expected: user-profile is up, and the console's Services tab shows it up, not
  "not built yet".

---

### Task 2: Editing account data and preferences

**Files:**
- Create: `aalai_user_profile/rules.py`, `tests/test_editing.py`.
- Modify:
  - `aalai_user_profile/{accounts,api}.py`;
  - the console: `aalai_dev_console/main.py` (`CallBody.method` adds `"PATCH"`),
    `static/index.html` (the raw form's method list adds PATCH; the edit forms),
    `static/app.js` and `static/status.js`;
  - `tests/test_dev_console.py` and `tests/test_features.py`.

**Interfaces:**
- Consumes: `AccountStore`, `direct_user` (Task 1).
- Produces:
  - **`rules.py`.** Each rule raises `ValidationFailed` with the code given.
    - `CHANNELS = ("in_app", "email", "sms", "whatsapp", "push")`,
      `CATEGORIES = ("security", "transactional", "marketing")`,
      `OPTIONAL_CATEGORIES = ("transactional", "marketing")` (design §10).
    - `display_name(value: str) -> str`: the P6 rule. Code `invalid_display_name`.
    - `language_tag(value: str) -> str`: matches `^[A-Za-z]{2,3}(-[A-Za-z]{4})?(-([A-Za-z]{2}|[0-9]{3}))?$`.
      It returns the language in lower case, the script in title case and the region in
      upper case. Code `invalid_language`.
    - `channels(value: list) -> list[str]`: 1–5 unique members of `CHANNELS`, order kept.
      Code `invalid_channels`.
    - `quiet_hours(value: dict | None) -> dict | None`: the keys are exactly `start`, `end`
      and `timezone`. Times match `^([01]\d|2[0-3]):[0-5]\d$`, `start != end`, and
      `timezone` is in `zoneinfo.available_timezones()` (computed once). Code
      `invalid_quiet_hours`. *Amended at final review:* less `localtime` and `Factory`, and
      the module refuses to load when the list is empty (P8, as amended).
    - `opt_outs(value: list) -> list[str]`:
      - `"security"` → `security_always_delivered`;
      - otherwise members of `OPTIONAL_CATEGORIES` with no duplicates, returned in
        `CATEGORIES` order;
      - code `invalid_opt_outs`.
  - **`AccountStore` gains two methods.** Both take `(conn, identity_id, changes: dict)` and
    return `list[str]`. They lock the row with `select … for update`, apply the changes,
    re-encrypt and bump `users.updated_at` only if something changed, and return the sorted
    names of the changed fields.
    - `.update_account(conn, identity_id, changes: dict) -> list[str]`.
    - `.update_preferences(conn, identity_id, changes: dict) -> list[str]`.
  - **`PATCH /v1/users/me`** (`direct_user`) takes `{"display_name"?: str | null,
    "preferred_language"?: str}`:
    - `display_name: null` clears the name;
    - `preferred_language: null` → 422 `invalid_language`;
    - only the fields present (`model_fields_set`) are applied.
    - *Amended at final review:* the fields are checked in the body model's field order, so
      with several bad fields the one declared first decides. It had followed set order,
      which can change between process starts (F6). The preferences PATCH does the same.
  - **`PATCH /v1/users/me/preferences`** (`direct_user`) takes `{"channels"?,
    "quiet_hours"?: dict | null, "notification_opt_outs"?}`. `quiet_hours: null` turns quiet
    hours off.
  - Both PATCH routes run `ensure` first and answer 200 with the `GET /v1/users/me` body.
  - **Events and audit.** When the list of changed fields is not empty:
    - emit `profile.updated` with data `{"identity_id", "fields"}`;
    - audit `user_profile.account.updated` or `user_profile.preferences.updated` with
      details `{"fields": [...]}`.
  - **Console.**
    - `CALLS.editAccount` and `CALLS.editPreferences`, built with `mine("PATCH", …)`.
    - Two new "What's built" checks inside `checkSignedIn`, each with `needsSession` and
      placed before the sign-out check:
      - "My account data (GET /v1/users/me)": 200 and `body.aalai_id ===
        tokens.aalai_id`;
      - "Update my preferences (PATCH /v1/users/me/preferences)": it sends
        `{"notification_opt_outs": ["marketing"]}`; pass means 200 and the reply lists
        `marketing`.

- [ ] **Step 1: Write failing tests** in `test_editing.py`:
  - `test_edit_name_and_language_round_trip`: `" Priya Raman "` and `"ta-in"` →
    `"Priya Raman"` and `"ta-IN"`, also in a later GET.
  - `test_display_name_rules` (Review Focus 3).
    - Each of these → 422 `invalid_display_name`: `""`, `"   "`, `"a" * 101`,
      `"Priya\u202eRaman"`, `"Priya\u2066x"`, `"Priya\x07"`, `"Pri\nya"`,
      `"\ufeffPriya"`, `"Priya\x00"`, and a lone `"\ud800"` sent as raw JSON.
    - `"Jose\u0301"` is stored as `"José"` (NFC).
    - `"കാര്\u200dത്തിക്"` is accepted with its ZWJ kept, and 100 characters are accepted.
  - `test_display_name_null_clears_it`.
  - `test_language_tag_rules`:
    - accepted: `"hi"`, `"ta-IN"`, `"zh-Hant-TW"`, `"es-419"`;
    - `"english"`, `""`, `"t"`, `"ta_IN"` and `null` → 422 `invalid_language`.
  - `test_edit_preferences_round_trip`.
  - `test_channel_rules`:
    - `[]`, `["sms", "sms"]`, `["fax"]` and 6 items → 422 `invalid_channels`;
    - `["whatsapp", "in_app"]` keeps its order.
  - `test_quiet_hours_rules`:
    - `{"start": "22:00", "end": "07:00", "timezone": "Asia/Kolkata"}` is accepted
      (overnight);
    - start == end, `"24:00"`, `"7:00"`, `"Mars/Olympus"`, `"../../etc/passwd"`, a missing
      key and an extra key → 422 `invalid_quiet_hours`;
    - `null` turns them off.
  - `test_security_notices_cannot_be_opted_out`:
    - `["security"]` → 422 `security_always_delivered`;
    - `["marketing", "marketing"]` → 422 `invalid_opt_outs`;
    - `["marketing", "transactional"]` is stored as `["transactional", "marketing"]`.
  - `test_unknown_fields_are_refused`: `{"quiet_hour": null}` and
    `{"display_name": "x", "role": "admin"}` → 422.
  - `test_profile_updated_lists_changed_fields_only`: a PATCH of the language alone → event
    data exactly `{"identity_id": X, "fields": ["preferred_language"]}`.
  - `test_patch_with_same_values_emits_nothing` (Review Focus 2): 200, no `profile.updated`,
    and no domain audit. The only record is the request-level `http.PATCH /v1/users/me`.
  - `test_concurrent_patches_of_different_fields_both_survive` (Review Focus 2): 20 rounds.
    In each round, one thread PATCHes the name, one the language and one the quiet hours.
    The final GET shows every last value.
  - `test_account_values_appear_nowhere_in_plaintext`: after PATCHes containing
    `"Priya Raman"` and `"Asia/Kolkata"`, no `text` or `jsonb` column of any table
    (`information_schema.columns`) contains `Priya` or `Kolkata`, and neither does
    `caplog`.
  - `test_edit_creates_the_account_if_missing`.
  - `test_edits_are_audited_with_field_names_only`.
  - In the console:
    - `test_call_forwards_patch`: a PATCH reaches the upstream with its JSON body;
    - `test_user_profile_tab_edits_account_and_preferences`;
    - `test_whats_built_checks_the_user_profile`: `status.js` names both new checks.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/user-profile tools -q`).
- [ ] **Step 5:** Commit `feat(user-profile): edit account data and communication preferences`.

---

### Task 3: Vault-section metadata for data-vault

**Files:**
- Create: `migrations/0002_vault_sections.sql`, `aalai_user_profile/{sections,internal_api}.py`,
  `tests/test_sections.py`.
- Modify: `aalai_user_profile/{main,api}.py`; the console's `index.html` and `app.js` (a new
  tab, "Vault sections"); `tests/test_dev_console.py`.

**Interfaces:**
- Consumes: `AccountStore.ensure` (Task 1).
- Produces:
  - **Table (0002).** `user_profiles(identity_id text not null references users, section
    text not null check (section in ('basic','lifestyle','shopping','location','family')),
    version bigint not null check (version >= 1), updated_at timestamptz not null default
    now(), primary key (identity_id, section))`.
  - **`sections.py`.**
    - `VAULT_SECTIONS = ("basic", "lifestyle", "shopping", "location", "family")`.
    - `record_section(conn, identity_id: str, section: str, version: int) -> dict`:
      - It returns `{"section", "version", "updated_at", "changed": bool}`.
      - It is one statement: `insert … on conflict (identity_id, section) do update set
        version = excluded.version, updated_at = now() where user_profiles.version <
        excluded.version returning …`.
      - When no row comes back, the stored version decides: equal → `changed: false`;
        greater → `Conflict("stale_version", details={"current": n})`.
    - `list_sections(conn, identity_id) -> list[dict]`: `[{"section", "version",
      "updated_at"}]` in `VAULT_SECTIONS` order.
  - **`PUT /internal/v1/vault-sections`** (INTERNAL, `services=("data-vault",)`):
    - The body is `{"identity_id", "section", "version"}`, with `extra="forbid"` and
      `version` a strict int from 1 to 2⁵³. It answers 200 with the `record_section` dict.
    - Errors: 422 `invalid_identity_id` (not a `usr_` ID), 422 `invalid_section`, 409
      `stale_version`.
    - It runs `ensure` first; a created row audits `user_profile.account.created` with
      details `{"trigger": "vault_section"}`.
    - When `changed`, it emits `vault.section_updated` with data `{"identity_id",
      "section", "version"}`, and audits `user_profile.vault_section.recorded` with details
      `{"section", "version"}` (the actor is data-vault).
  - The `GET /v1/users/me` body, and the PATCH bodies, add `"sections": list_sections(…)`.
  - **Console.** A "Vault sections" tab with a form `data-call="recordSection"`:
    `{target: "user-profile", method: "PUT", path: "/internal/v1/vault-sections", body}`.
    Its hint says to set "Act as" to data-vault.

- [ ] **Step 1: Write failing tests** in `test_sections.py`:
  - `test_record_section_then_me_lists_it`.
  - `test_same_version_again_is_idempotent_and_silent`: `changed` is false, and there is
    still one event and one audit.
  - `test_older_version_is_409_stale_version`: details `{"current": 3}`.
  - `test_section_names_are_a_closed_list`: `"service"`, `"Lifestyle"`, `"documents"`, `""`
    and `"basic "` → 422 `invalid_section`.
  - `test_only_data_vault_may_record`:
    - `probe` and `identity` → 403 `service_not_allowed`;
    - no token → 401;
    - a person's access token → 401.
  - `test_section_event_carries_metadata_only`: the data keys are exactly
    `{"identity_id", "section", "version"}`.
  - `test_concurrent_records_keep_the_highest_version`: versions 1 to 20, shuffled across
    8 threads.
    - The final version is 20.
    - Each answer is 200 or 409, never 500.
    - There is one event per version that advanced.
  - `test_record_for_an_account_not_yet_created_creates_it`: the audit trigger is
    `vault_section`.
  - `test_identity_id_must_be_a_user_id`: `"biz_…"` and `"x"` → 422
    `invalid_identity_id`.
  - `test_version_must_be_a_positive_integer`: `0`, `-1`, `"3"`, `1.5` and `true` → 422.
  - In the console: `test_vault_sections_tab_records_as_data_vault`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/user-profile tools -q`).
- [ ] **Step 5:** Commit `feat(user-profile): vault-section metadata for data-vault`.

---

### Task 4: Dependents: guardians of minors, and the GuardianVerifier

**Files:**
- Create:
  - `migrations/0003_dependents.sql`;
  - `aalai_user_profile/{identity_client,guardians,dependents,api_dependents}.py`;
  - `tests/{profile_fake_identity,test_guardians,test_dependents}.py`.
- Modify:
  - `aalai_user_profile/{main,settings}.py` and `tests/conftest.py`;
  - `services/identity/aalai_identity/internal_api.py`,
    `services/identity/tests/conftest.py` (`SERVICES` adds `"user-profile"`) and
    `services/identity/tests/test_identities.py`;
  - `services/authentication/tests/fake_identity.py`: `get_identity` also returns
    `"verified"`. Without it, authentication's
    `test_fake_identity_mirrors_identity_internal_api` (which compares answer shapes with
    `_shape`) fails;
  - `gateway/aalai_gateway/routes.py` and `gateway/tests/test_gateway.py`;
  - the console: `index.html`, `app.js` (a new tab, "Dependents") and
    `tests/test_dev_console.py`.

**Interfaces:**
- Consumes: `AccountStore` (`ensure`, `read`, `update_account`), `rules.display_name` and
  `rules.language_tag` (Task 2), `ServiceClient`.
- Produces:
  - **Identity.**
    - `POST /internal/v1/identities` adds `"user-profile"` to `services`. An `identifier`
      is still allowed from `authentication` only. *Amended at final review:* user-profile
      may create only kind `user`: any other kind from it is 403 `service_not_allowed`
      (P15 as amended; `test_user_profile_may_create_only_user_identities`).
    - `GET /internal/v1/identities/{identity_id}` adds `"verified"`: the identifier types
      the identity holds, in the order `["email", "mobile"]`, with no values.
  - **`identity_client.py`.**
    - The `IdentityClient` protocol has two methods:
      - `.create_user_identity() -> dict`: `{"id", "did", "kind"}`;
      - `.get_identity(identity_id: str) -> dict | None`: `{"id", "kind", "did",
        "status", "verified"}`.
    - `HttpIdentityClient(signer, directory)`: a 404 → `None`; a 5xx or no answer → 503
      `identity_unavailable`. *Amended at final review:* only `get_identity` reads a 404 as
      `None`. Any other 4xx → 503 `identity_unavailable` as well, logged at warning with
      identity's status and error code only (Global Constraints, as amended;
      `test_an_identity_refusal_is_503_identity_unavailable`).
  - **`guardians.py`.**
    - `@dataclass(frozen=True) GuardianVerification(method: str, verified_at: datetime)`.
    - The `GuardianVerifier` protocol: `.verify(holder_id: str, evidence: dict) ->
      GuardianVerification`.
    - `SelfDeclarationVerifier(identity: IdentityClient, clock, env: str)`, with
      `METHOD = "self_declaration+verified_mobile"`. It checks, in this order:
      1. `env == "prod"` → 503 `guardian_verification_unavailable`, with no call made;
      2. the evidence must be exactly `{"method": "self_declaration", "adult": true,
         "guardian": true}`, else 422 `invalid_guardian_evidence`;
      3. the identity's status is not `active` → 403 `guardian_not_verified`, details
         `{"reason": "identity_inactive"}`;
      4. `"mobile"` is not in `verified` → 403 `guardian_not_verified`, details
         `{"reason": "mobile_not_verified"}`.
  - **App and settings.**
    - `build_app(…, identity: IdentityClient | None = None, guardian_verifier:
      GuardianVerifier | None = None, clock: Callable[[], float] = time.time)`.
    - `UserProfileSettings.max_dependents: int = 10`.
  - **Table (0003).** `dependents(…)` has these columns:
    - `id text primary key` (`dep_`) and `type text not null check (type in ('guardian',
      'family_delegate'))`;
    - `holder_id text not null references users` (the guardian, or the delegate) and
      `dependent_id text not null references users` (the minor, or the adult who chose the
      delegate);
    - `status text not null default 'active' check (status in ('active', 'ended'))`;
    - `verification_method text` and `verified_at timestamptz`;
    - `idempotency_key_hash text`;
    - `created_at timestamptz not null default now()`, `ended_at timestamptz` and
      `end_reason text`;
    - `check (holder_id <> dependent_id)` and `check ((type = 'guardian') =
      (verification_method is not null))`.

    Indexes:
    - unique `(dependent_id) where type = 'guardian' and status = 'active'`;
    - unique `(holder_id, dependent_id, type) where status = 'active'`;
    - unique `(holder_id, idempotency_key_hash) where idempotency_key_hash is not null`;
    - `(holder_id) where status = 'active'`.
  - **`dependents.py`.**
    - `add_guardian_link(conn, *, holder_id, dependent_id, verification:
      GuardianVerification, idempotency_key_hash: str | None) -> str`: returns the link ID.
    - `guardian_links(conn, holder_id) -> list[dict]`.
    - `guardian_link(conn, holder_id, link_id) -> dict | None`.
    - `link_for_key(conn, holder_id, key_hash) -> dict | None`.
  - **`POST /v1/users/me/dependents`** (`direct_user`). The body is `{"display_name"
    (required, rules.display_name), "preferred_language"?, "guardian_evidence": dict}`; the
    optional header is `Idempotency-Key`. The steps, in order:
    1. Check the name and language (the Task 2 rules), then the key:
       `^[\x21-\x7e]{1,200}$`, else 422 `invalid_idempotency_key`.
    2. In one transaction, count the holder's active guardian links, then look the key up.
       If the key was used before, answer 200 with that link.
    3. Check the limit in advance, on that count: 409 `dependent_limit`.
    4. `guardian_verifier.verify`.
    5. `identity.create_user_identity()`.
    6. One unit of work:
       - `ensure` the holder's row, then lock it (`lock_holder`, P30);
       - look the key up again (200 with that link), then check the limit again;
       - `ensure` the minor's row;
       - `update_account` on the minor's row (so a `user.registered` that arrived first
         cannot lose the name);
       - `add_guardian_link`;
       - emit `dependent.linked` with `{"link_id", "type", "holder_id", "dependent_id"}`;
       - audit `user_profile.dependent.added` (resource `dependent_link`/`dep_…`, details
         `{"type": "guardian", "verification_method"}`).

    *Amended at final review:* these are the steps as built. The plan had the key lookup
    before the count, and step 6 locking the holder's row before `ensure`. Counting first
    means the lookup sees any link the count included, so a tap racing one with the same
    key for the last place gets that link, not 409 (Task 4 ruling). A lock on a missing row
    locks nothing, so the row is ensured first.

    The answer is 201 with the item. If the unique key index loses a race, the request
    answers 200 with the winner's link, and the identity minted for the loser stays
    unlinked (see the hand-over to Plan 6).
  - **The item shape** is `{"link_id", "type": "guardian", "dependent": {"aalai_id",
    "display_name", "preferred_language"}, "verification": {"method", "verified_at"},
    "created_at"}`.
  - **`GET /v1/users/me/dependents`** → `{"dependents": [item…]}`: the active guardian links
    the caller holds.
  - **`PATCH /v1/users/me/dependents/{link_id}`**:
    - It takes the Task 2 `PATCH /v1/users/me` body, but `display_name: null` → 422
      `invalid_display_name`.
    - It answers 200 with the item, emits `profile.updated` for the minor's `identity_id`,
      and audits `user_profile.dependent.updated` with details `{"fields"}`.
    - A link that is not the caller's, not active or not a guardian link → 404.
  - **Gateway.** `"/v1/dependents"` is removed from identity's prefixes.
  - **Console.** A "Dependents" tab (`data-needs-sign-in`) with `CALLS.addDependent` (three
    evidence fields), `CALLS.myDependents` and `CALLS.editDependent`. Its hint says the
    guardian needs a verified mobile.
  - **Test fake.** `ProfileFakeIdentity`:
    - `.add_person(verified=("mobile",), status="active") -> str`;
    - `.down = True` makes every call raise 503 `identity_unavailable`;
    - `.on_create` is a hook run before `create_user_identity` returns;
    - `.created` lists the IDs minted.

- [ ] **Step 1: Write failing tests**:
  - In `test_dependents.py`:
    - `test_add_a_minor_creates_an_identity_and_a_guardian_link`:
      - 201;
      - the fake minted one user identity, with no identifier;
      - GET lists the minor with their name;
      - the outbox has `dependent.linked` with data exactly `{"link_id", "type":
        "guardian", "holder_id", "dependent_id"}`;
      - the audit's `resource_id` is the `dep_` ID, and the minor's AALAI ID is not in
        `resource_id` or `details`.
    - `test_same_idempotency_key_makes_one_dependent` (Review Focus 4):
      - 201, then 200 with the same `link_id`, and one identity minted;
      - the raw key is in no column;
      - `"a b"` and 201 characters → 422 `invalid_idempotency_key`.
    - `test_concurrent_adds_with_one_key_make_one_link` (Review Focus 4): 5 threads → one
      link, and every answer carries that `link_id`.
    - `test_identity_down_is_503_and_nothing_written`: 503 `identity_unavailable`, with no
      new `users` or `dependents` row and no event.
    - `test_dependent_limit`: the 11th → 409 `dependent_limit`, with no identity minted for
      it.
    - `test_edit_a_dependents_account`:
      - 200, and `profile.updated` names the minor's ID;
      - `display_name: null` → 422 `invalid_display_name`;
      - another holder's link and an unknown link → 404.
    - `test_name_survives_user_registered_arriving_first`: `on_create` delivers
      `user.registered` for the new ID, and the name is still set afterwards.
    - `test_name_survives_user_registered_arriving_late`.
    - `test_dependent_routes_need_a_direct_user`: agent, application-bound and `act`
      tokens → 403 on POST, GET and PATCH.
    - `test_fake_identity_mirrors_identity_internal_api`: the same two calls against a real
      `aalai_identity` app agree.
  - In `test_guardians.py`:
    - `test_guardian_needs_a_verified_mobile`: an email-only guardian → 403
      `guardian_not_verified` with reason `mobile_not_verified`, and nothing minted;
    - `test_guardian_evidence_must_be_the_self_declaration`: missing evidence,
      `adult: false`, an extra key and `method: "digilocker"` → 422
      `invalid_guardian_evidence`;
    - `test_self_declaration_is_refused_in_prod`: 503 `guardian_verification_unavailable`,
      with the fake never called;
    - `test_inactive_guardian_refused`.
  - In identity:
    - `test_user_profile_may_create_a_user_identity_without_an_identifier`: 201 and
      `user.registered`; with an identifier → 403 `service_not_allowed`;
    - `test_internal_get_lists_verified_contact_types_without_values`.
  - In the gateway: `test_dependents_routes_reach_user_profile`:
    - `/v1/users/me/dependents` and `/v1/users/me/delegations:accept` → `user-profile`;
    - `resolve("/v1/dependents") is None`.
  - In the console: `test_dependents_tab_adds_and_lists_minors`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/user-profile services/identity services/authentication gateway tools -q`).
- [ ] **Step 5:** Commit `feat(user-profile): guardians add minors through a GuardianVerifier`.

---

### Task 5: Family delegates

**Files:**
- Create: `migrations/0004_delegation_invites.sql`,
  `aalai_user_profile/{delegations,api_delegations}.py`, `tests/test_delegations.py`.
- Modify: `aalai_user_profile/{main,settings}.py`; the console: `index.html`, `app.js` and
  `status.js` (the "Dependents" tab gains "Family delegates"; one more check; one more "Try
  these yourself" line, "Dependents and family delegates: the Dependents tab");
  `tests/test_dev_console.py` and `tests/test_features.py`.

**Interfaces:**
- Consumes: `dependents` and its indexes (Task 4), `AccountStore` (Task 1), `clock`
  (Task 4).
- Produces:
  - **Settings.** `delegation_invite_ttl_s: int = 259200` (72 h), `max_delegates: int = 10`,
    `max_open_invites: int = 10`.
  - **Table (0004).** `delegation_invites(…)` has these columns:
    - `id text primary key` (`dli_`);
    - `dependent_id text not null references users` (the inviting adult);
    - `code_hash text not null unique`;
    - `created_at timestamptz not null default now()` and `expires_at timestamptz not
      null`;
    - `accepted_at timestamptz` and `accepted_link_id text references dependents`;
    - `cancelled_at timestamptz`;
    - `check ((accepted_at is null) = (accepted_link_id is null))` (an accepted invite made
      a link) and `check (accepted_at is null or cancelled_at is null)` (used or cancelled,
      never both).

    Indexes: `(dependent_id) where accepted_at is null and cancelled_at is null`, and
    `dependents_active_delegates` on `dependents (dependent_id) where type =
    'family_delegate' and status = 'active'` (an adult's delegates, listed and counted).
    Two people may each be the other's delegate.

    *Amended at final review:* the two checks, the second index and mutual delegation are as
    built (Task 5 ruling: integrity backstops, and nothing forbids mutual links). Erasure
    deletes invite rows: a used invite can be detached only by rewriting it as cancelled
    (see the hand-over to Plan 6).
  - **`delegations.py`.**
    - `create_invite(conn, dependent_id, *, now: datetime, ttl_s: int) -> tuple[str, str,
      datetime]`: returns `(invite_id, code, expires_at)`. The code is
      `secrets.token_urlsafe(32)`, stored as `sha256(code).hexdigest()`.
    - `accept_invite(conn, code, delegate_id, *, now, max_delegates) -> tuple[str, str]`:
      returns `(link_id, grantor_id)`. The steps:
      1. strip the whitespace around the code, then `select … for update` the invite by
         hash;
      2. if it is unknown, accepted, cancelled or expired → 404 `invite_not_found` (codes
         over 100 characters, or not ASCII, get the same answer without hashing);
      3. the grantor is the caller → 409 `cannot_delegate_to_self`;
      4. lock the grantor's `users` row (`lock_holder`);
      5. an active link already exists → 409 `already_delegated`;
      6. the grantor has `max_delegates` → 409 `delegate_limit`;
      7. otherwise insert the `family_delegate` link (holder = the delegate), then mark the
         invite accepted with its ID.

      A refusal leaves the invite unconsumed. *Amended at final review:* these are the
      steps as built. The grantor's row is locked before the `already_delegated` check: one
      person accepting two of an adult's invites at once otherwise got a 500 from the
      one-active-link index (Task 5 ruling). A pasted code often brings a space or a line
      break, which is not part of it (F4). `max_delegates` and `now` are keyword arguments
      because the data layer reads no settings and every time comes from the app clock
      (Task 5 ruling).
    - `cancel_invite(conn, invite_id, caller_id, *, now) -> bool`.
    - `end_delegation(conn, link_id, caller_id, *, now) -> tuple[dict, str] | None`: returns
      the link and the reason. The reason is `revoked` when the caller is the adult and
      `resigned` when the caller is the delegate. Guardian links → `None`.
    - *Amended at final review:* `cancel_invite` and `end_delegation` take `now` as a
      keyword argument, as `accept_invite` does (Task 5 ruling).
  - **Routes** (`direct_user`; codes travel only in bodies):
    - `POST /v1/users/me/delegations` takes `{}` and answers 201 `{"invite_id",
      "invite_code", "expires_at"}`. 409 `invite_limit` and 409 `delegate_limit` are
      checked under the adult's row lock. Audit `user_profile.delegation.invited`
      (resource `delegation_invite`/`dli_…`).
    - `POST /v1/users/me/delegations:accept` takes `{"invite_code"}` and answers 201
      `{"link_id", "type": "family_delegate", "grantor": {"aalai_id", "display_name"},
      "created_at"}`. It emits `dependent.linked` and audits
      `user_profile.delegation.accepted` (resource `dependent_link`/`dep_…`).
    - `GET /v1/users/me/delegations` → `{"delegates": [{"link_id", "delegate": {"aalai_id",
      "display_name"}, "created_at"}], "delegated_to_me": [{"link_id", "grantor": {…},
      "created_at"}], "invites": [{"invite_id", "created_at", "expires_at"}]}`. Only open
      invites are listed, and never a code.
    - `DELETE /v1/users/me/delegations/{id}`:
      - a `dli_…` ID → `cancel_invite`, 204, audit
        `user_profile.delegation.invite_cancelled`;
      - a `dep_…` ID → `end_delegation`, 204, emit `dependent.unlinked` with
        `{"link_id", "type", "holder_id", "dependent_id", "reason"}`, audit
        `user_profile.delegation.ended` with details `{"reason"}`;
      - anything else → 404.
  - **Console.**
    - `CALLS.inviteDelegate`, `acceptDelegation`, `myDelegations` and `endDelegation`.
    - One more check in `checkSignedIn`, with `needsSession`: "Invite a family delegate,
      then cancel the invite". Pass means 201, then 204, with the code never shown.

- [ ] **Step 1: Write failing tests** in `test_delegations.py`:
  - `test_invite_accept_and_both_sides_list_it`.
  - `test_invite_code_is_shown_once_and_stored_only_as_a_hash`: the code is in no column,
    in no GET, in no outbox row and not in `caplog`.
  - `test_invite_expires_after_72_hours`: on the test clock, 259 199 s still accepts, and
    259 200 s → 404.
  - `test_invite_refusals_do_not_consume_it` (Review Focus 4): the adult's own code → 409
    `cannot_delegate_to_self`, and then another person accepts it → 201.
  - `test_already_delegated_is_409_and_leaves_the_invite_open`.
  - `test_unknown_used_cancelled_or_expired_code_is_one_404`: the bodies are identical apart
    from `request_id`, including for a 10 000-character code.
  - `test_concurrent_accepts_make_one_link` (Review Focus 4): 5 people race one code → one
    201 and four 404s, with one link.
  - `test_either_side_can_end_the_link`:
    - the reasons are `revoked` and `resigned`;
    - the `dependent.unlinked` data is exact;
    - a third person, or a link already ended → 404.
  - `test_cancel_an_open_invite`: accepting it afterwards → 404.
  - `test_invite_and_delegate_limits`: the 11th open invite → 409 `invite_limit`; accepting
    at `max_delegates` → 409 `delegate_limit`, and the invite stays open.
  - `test_guardian_links_are_not_delegations`: deleting a guardian `dep_` → 404, and the
    delegations list leaves guardian links out.
  - `test_every_public_route_refuses_non_direct_users` (Review Focus 5): for every SELF
    route in `app.routes`, with `{}` bodies, agent, application-bound and `act` tokens →
    403 `user_required`. The census fails if a new route is missed.
  - In the console: `test_dependents_tab_invites_and_accepts_family_delegates` and
    `test_whats_built_checks_a_delegation_invite`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`.venv/bin/pytest services/user-profile tools -q`).
- [ ] **Step 5:** Commit `feat(user-profile): family delegates by invite`.

---

### Task 6: Wiring, service boundaries, cross-service E2E, versioning text

**Files:**
- Create: `tests/e2e/test_user_profile.py`.
- Modify:
  - `tests/e2e/conftest.py` and `tests/e2e/test_identity_auth.py`;
  - `tests/test_service_boundaries.py`;
  - `README.md` and `FEATURES.md` (the Versioning text).
- Check (Task 1 already changed them): `scripts/services.conf` and
  `.github/workflows/ci.yml`.

**Interfaces:**
- Consumes: everything above, plus authentication's OTP registration through the gateway
  and the dev inbox.
- Produces:
  - **The e2e fixture.**
    - `COMMANDS["user-profile"] = [sys.executable, "-m", "aalai_user_profile.main"]`.
    - `DATABASES["user-profile"] = "aalaipf_user_profile_test"`. It is spelled out because
      the current comprehension would give `aalaipf_user-profile_test`.
    - Start order: events, audit, identity, authentication, **user-profile**, then
      `p.wait_for_subscription("user-profile")`, then probe and gateway.
    - *Amended at final review:* the fixture also raises the gateway's rate limits,
      `AALAI_GATEWAY_RATE_LIMIT_OTP=1000` and `AALAI_GATEWAY_RATE_LIMIT_ALL=10000`. Every
      E2E request comes from 127.0.0.1, and the suite's registrations used the whole
      20-a-minute OTP limit (T1). The gateway honours the two settings outside prod, and in
      prod refuses to start with either changed.
  - **The boundary test.** The expected package set adds `aalai_user_profile`.
  - **FEATURES.md, Versioning.** The first two platform bullets become exactly:
    - "The platform MINOR counts merged plans, in merge order: the Nth plan merged to `main`
      is `0.N.0` (Plan 1 → `0.1.0`, Plan 2 → `0.2.0`, Plan 4a → `0.3.0`)."
    - "Each reviewed task pushed on a plan's branch is a pre-release `0.N.0-alpha.<n>` of the
      version that plan will merge as."
  - **README.md.**
    - The stack table gets a user-profile row (8103: account data and preferences,
      vault-section metadata, dependents and family delegates).
    - "profiles" leaves the not-built list; business profiles stay in it.
    - The install line adds `-e services/user-profile`.
    - The `dev.sh start` comment lists user-profile.
    - The e2e coverage sentence names the new tests.

- [ ] **Step 1: Write failing tests**:
  - `test_services_import_no_other_service_package` with the new package in the expected
    set.
  - E2E (marker `e2e`), all through the gateway, in `test_user_profile.py`:
    - `test_registration_creates_the_account_and_it_is_editable_through_the_gateway`:
      1. Register a new `@example.test` person by OTP.
      2. Before any user-profile call, their `users` row appears within 10 s (the event
         path), and the audit DB holds `user_profile.account.created` with trigger
         `user.registered`.
      3. `GET /v1/users/me` shows the defaults.
      4. `PATCH /v1/users/me` with `"Priya Raman"` / `"ta-IN"`, and `PATCH
         /v1/users/me/preferences` with quiet hours and `["marketing"]`, both return 200; a
         GET shows them.
      5. The events DB has `profile.updated` with data keys exactly `{"identity_id",
         "fields"}`.
      6. `/internal/v1/audit/verify` reports both checks ok.
      7. No `text` or `jsonb` column in the user-profile, events or audit databases
         contains `Priya`.
    - `test_guardian_adds_a_minor_through_the_gateway`:
      1. Register by mobile (`+9198…`, random).
      2. `POST /v1/users/me/dependents` with the self-declaration → 201.
      3. Identity's DB has the minor with kind `user` and zero `identity_credentials`.
      4. The list and an edit work.
    - `test_family_delegate_invite_accept_and_end_through_the_gateway`:
      1. Two people.
      2. Invite, accept; both lists show the link.
      3. The adult ends it, and `dependent.unlinked` reaches the events log.
  - In `test_identity_auth.py`: `test_logout_denies_next_request_everywhere` (Review Focus 5)
    also expects `GET /v1/users/me` → 401 within 1 s after sign-out.
    *Amended at final review:* each service's next request, `GET /v1/users/me` included,
    answers 401 `session_revoked` with no retry, but only the first is timed against the
    1 s budget. The budget is for how fast the sign-out is seen; when it covered all five
    requests, each new service added a round trip to it (T6).
- [ ] **Step 2:** `.venv/bin/pytest -m e2e -v`. Expected: the new tests FAIL.
- [ ] **Step 3:** Wire up the conftest, then update the README and the FEATURES Versioning
  text.
- [ ] **Step 4:** `.venv/bin/pytest -q` and `.venv/bin/pytest -m e2e -v`. Expected: all
  PASS.
- [ ] **Step 5:** Commit `feat: user-profile wired end to end`.
- [ ] **Step 6 (controller):** `scripts/dev.sh status` and `curl -s localhost:8100/readyz`,
  against the running dev stack. Expected: user-profile is up. Then, on the console's "What's
  built" page, "Run all checks" passes the user-profile checks.

---

## Handed to later plans

*Amended at final review:* rewritten from the final review (S1, S2, S6, S7) and its rulings, so
that each later plan gets exact requirements, one per line. The lines that were true are kept.

- **Plan 4 (business-profile)** keeps business profiles.
- **Plan 3 (authorization and tenancy).**
  - *Authorization.* Its ABAC rule "dependents only within the guardian's scope" learns
    links from `dependent.linked` and `dependent.unlinked`.
  - Nothing replays events today: an event reaches only the subscribers that exist when it
    is published. Plan 3 must backfill the links made before it subscribes (its draft's
    Task 11 builds `POST /internal/v1/replays` for `dependent.linked` and
    `dependent.unlinked`).
  - Authority derived from a link checks both identities' status at decision time:
    user-profile does not track suspension (F12).
  - identity's `GET /internal/v1/identities/{id}` is open to every service and now answers
    which contact types are verified (X-2). The Plan 3 task that first calls it from tenancy
    narrows it to `services=("authentication", "user-profile", "tenancy")`, with a refusal
    test.
  - **Before a delegation carries any authority** (it carries none in v0.3.0):
    - define delegate scopes (Plan 4a records none, P22);
    - require a recent sign-in to make an invite;
    - decide whether any holder of a code may accept it (P21), or invites are bound to a
      person;
    - give the adult something to recognise the delegate by: a person with no display name
      can accept, and is then shown by AALAI ID only (F8);
    - answer the maker's cancel of an invite accepted a moment earlier with 409 and the
      link, not 404 (X-4);
    - notify the adult when a delegate accepts (with Plan 8).
- **Plan 5 (data-vault).**
  - After each section write it calls `PUT /internal/v1/vault-sections` with the section's
    version.
  - With Plan 3, decide how a guardian acts for a minor's vault: design §6 has the guardian
    hold the minor's vault keys, and no route here takes a token that acts for another
    person (P11, S6).
- **Plan 6 (consent and deletion).** This plan needs these, as Plan 2's ruling 2 did:
  - **Minors.** The guardian approves consent for the minor. The age-18 claim needs age
    evidence (the server holds no date of birth), hands the keys over, ends the guardian
    link with `dependent.unlinked` reason `claimed`, and grants must be re-confirmed within
    30 days.
  - **An `identity.deleted` handler** (source `identity`), in one transaction and in this
    order (S1/D1):
    1. delete every `delegation_invites` row where the person is the adult, in every state,
       and every invite whose `accepted_link_id` is a link the person is on;
    2. delete (not end) every `dependents` row the person is on, emitting
       `dependent.unlinked` with reason `deleted`;
    3. delete the person's `user_profiles` and `user_preferences` rows, then their `users`
       row.

    Why: the foreign keys have no `ON DELETE`, so an ended link or a spent invite still
    blocks the delete. An invite can be detached without reopening its code only by nulling
    `accepted_link_id` and `accepted_at` and setting `cancelled_at` in one update (the 0004
    check). The final review's verifier reproduced each failing order on a throwaway
    database.
  - Decide the fate of a minor whose only guardian is erased: their link row goes, and no
    one can reach their identity.
  - **Orphans.** Minor identities minted by an add that failed afterwards, that lost an
    idempotency race, or that raced other adds over the limit (identities are minted before
    the limit lock, X-1) are linked to no one. Each has a `users` row (the account) and a
    `user_preferences` row (`user.registered` creates them), and the orphan sweep deletes
    both.
  - **Before a real `GuardianVerifier` is enabled** (F1):
    - `Idempotency-Key` becomes required on `POST /v1/users/me/dependents`, and the
      console's form sends one (its proxy passes no headers today);
    - one guardian's adds are serialised before the mint (X-1);
    - a guardian can end a link added in error (end_reason `removed`, with
      `dependent.unlinked`), leaving the minor to the orphan sweep.
  - Once guardian links can end: a replayed `Idempotency-Key` answers only with an active
    guardian link (today it answers with the link whatever its status), and the dependent
    PATCH locks the link row.
  - Before adding end reasons, add check constraints that tie status `ended` to `ended_at`,
    `end_reason` to the known reasons, and `verified_at` to guardian links (D4).
  - **No resurrection.** `ensure` must not recreate an account for an erased identity, for
    example through a tombstone table.
  - Subscribers to `user.registered` must expect minors and orphans: people with no
    identifier and no login (F10).
  - **`profile.updated` refreshes authorized context** (design §5.8), read here as the
    Consent Manager's: what a requester is authorized to see is its grants and data
    packages (§7.2), kept current by ongoing grants (§7.3 step 5), and a person's name and
    preferences reach a requester only through a grant (§7.5). Plan 6 writes the handler,
    from the event's metadata only (`identity_id` and the changed field names): it marks
    the person's active grants that cover a changed field as needing a new package
    version and tells the person's portal. The Consent Manager cannot read packages, so
    the user portal (Plan 9) re-encrypts the changed fields and uploads the new versions
    (§7.3 step 5).
  - Audit visibility (deviation table): decide how records of a delegate's accept or
    resignation, and of a minor's add, name the adult or the minor, so that each can see
    them (P12 names only the actor).
- **Plan 8 (notifications).**
  - It reads the display name, preferred language and preferences through a new
    user-profile internal endpoint, keeping any cache fresh by `profile.updated`.
  - That endpoint creates the account, or answers the defaults, for a person with no
    account row.
  - It skips channels with no verified destination.
  - `security` ignores channels, quiet hours and opt-outs.
  - Notices about a minor go to their guardian: a minor has no destination and no login.
  - It defines what quiet hours mean across daylight-saving changes, and whether a
    whole-day window is wanted (user-profile refuses start == end today).
  - It sends no welcome notice to minors and orphans, who arrive as `user.registered` too
    (F10).
  - It tells the adult when a delegate accepts (with Plan 3).
- **Plan 10 (hardening).**
  - `GET /internal/v1/identities/{id}` carries AALAI IDs in the path, which reaches the
    access logs (with Plan 2's other access-log items).
  - A retention sweep of used, cancelled and expired invite rows (Task 5 ruling).
  - Services refuse to start unless `AALAI_ENV` is set explicitly: it defaults to `dev`, and
    every prod guard, the guardian verifier's included, fails open when it is unset (F11).
  - The master key: `LocalKeyManager.load_or_create` makes a new key when the file is
    missing, which makes every sealed row unreadable, so outside dev it must refuse when
    sealed rows exist.
  - CI installs Node explicitly (the console's Node tests skip silently without it), and
    pins dependency versions.
  - `Cache-Control: no-store` platform-wide (user-profile sets it now, X-3).
  - Prod rate limits an operator can tune: today prod refuses to start with a changed
    `AALAI_GATEWAY_RATE_LIMIT_ALL` or `AALAI_GATEWAY_RATE_LIMIT_OTP` (T1 ruling).
  - `GET /v1/audit/events` lists only what the caller did. When it lists events about a
    person (§10), it needs Plan 6's answer on audit visibility.
