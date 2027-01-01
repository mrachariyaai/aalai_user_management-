# Changelog

All notable changes to the AALAI platform. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). [FEATURES.md](FEATURES.md)
lists what each component does and its current version.

## [0.3.0] - 2027-01-01

Plan 4a complete: the user profile (PF-03), merged to `main`. No code changed since 0.3.0-alpha.7.

### Since 0.2.0
- **aalai-user-profile 0.5.1 (new):** a person's account (display name, preferred language and communication preferences), encrypted at rest and created when `user.registered` arrives; vault-section metadata for data-vault; guardians add minors, who get a real AALAI ID with no login; family delegates by a one-time invite code.
- **aalai-gateway 0.3.0:** the two rate limits are settings; prod refuses a changed one.
- **aalai-identity 0.8.1:** user-profile may create only user identities.
- **aalai-dev-console 0.17.0:** Profile and Dependents tabs, and the user-profile checks in "What's built".
- The API reference in `documentation/api`, built from the code and checked by a test.
- `documentation/plans/2026-12-31-plan-04a-user-profile-rulings.md`: every decision taken while executing Plan 4a and every deferred minor.

### Documentation
- `FEATURES.md` marks aalai-user-profile core done (Plan 4a).

## [0.3.0-alpha.7] - 2027-01-01

Plan 4a: fixes from the whole-branch review, and the record of Plan 4a's decisions.

### Added
- **aalai-gateway 0.3.0:** the two rate limits are settings: `AALAI_GATEWAY_RATE_LIMIT_ALL` (every request, default 300 a minute per client IP) and `AALAI_GATEWAY_RATE_LIMIT_OTP` (paths under `/v1/auth/otp`, default 20). Outside prod they can be changed, and the E2E suite raises them for its own gateway. In prod a changed value stops the gateway from starting.
- `documentation/plans/2026-12-31-plan-04a-user-profile-rulings.md`: every decision taken while executing Plan 4a and every deferred minor, with what the final review did about each.

### Fixed
- **aalai-user-profile 0.5.1:**
  - An invite code pasted with a space or a newline around it is accepted.
  - An account saved before a field existed reads that field's default, so a field a later plan adds to the account or the preferences cannot break older accounts.
  - When identity refuses user-profile's own call (for example after a service-key change), the person gets 503 `identity_unavailable`, not identity's 401 or 403 with an internal message.
  - Display names also refuse the Hangul filler characters, private-use characters, noncharacters and lone surrogates, which show as blank or break a page. A lone surrogate no longer causes a 500.
  - Quiet hours refuse the time-zone names `localtime` and `Factory`, and the service does not start on a host with no time-zone database.
  - A request with two invalid fields names the same field every time.
  - Every answer carries `Cache-Control: no-store`, so no browser or proxy keeps an invite code or a person's details.

### Changed
- The Plan 4a document matches the code where the two had drifted, and its hand-overs to Plans 3, 5, 6, 8 and 10 are exact. Among them is the order in which Plan 6 must delete a person's invites and links so that erasure succeeds; the review reproduced the failure of the old order on a throwaway database.
- A delegation gives the delegate no authority yet. FEATURES and the 0.3.0-alpha.5 entry below now say so; they read as if authorization already enforced delegate scopes.
- Tests compare the whole Postman collection with what the code builds (except the sample bodies), check every restricted internal route's caller list, run the dev console's two user-profile checks, and time only the first refusal in the sign-out test.
- `README.md` gives the real database names (for example `aalaipf_user_profile`), says when to rebuild the API reference, and lists the two rate-limit settings.

## [0.3.0-alpha.6] - 2027-01-01

Plan 4a, Task 6: user-profile wired end to end, and the API reference.

### Added
- Cross-service E2E tests, all through the gateway (`tests/e2e/test_user_profile.py`): registration creates the account through `user.registered`, and it can be edited; a guardian adds a minor; a family delegate is invited and accepts, and the link ends. After sign-out, user-profile also refuses the old token within 1 s.
- **API reference:** `documentation/api/API.md` lists all 73 endpoints, with a Postman collection and its dev environment. `scripts/build_api_collection.py` builds them from the code, and a test fails when they fall behind it.

### Changed
- **aalai-identity 0.8.1:** user-profile may create only user identities. Any other kind gets 403 `service_not_allowed`, and nothing is written.
- `README.md` lists user-profile in the stack table, the install line, `dev.sh` and the E2E coverage. `FEATURES.md` says how platform versions count merged plans.

## [0.3.0-alpha.5] - 2027-01-01

Plan 4a, Task 5: family delegates.

### Added
- **aalai-user-profile 0.5.0:** an adult invites a family delegate (`POST /v1/users/me/delegations`), who accepts with the invite code (`POST /v1/users/me/delegations:accept`). Both see the link (`GET /v1/users/me/delegations`), and either one ends it (`DELETE /v1/users/me/delegations/{id}`).
  - An invite code is shown once, works once and expires after 72 hours. Only its SHA-256 hash is stored. It never appears in a list, an event, an audit record, a log or an error.
  - An unknown, used, cancelled or expired code gets the same 404.
  - An adult can have up to 10 family delegates and 10 open invites. Accepting your own code, a second link to the same person, or a full list is refused, and the invite stays usable.
  - The adult revokes a delegate, or the delegate resigns. `dependent.linked` and `dependent.unlinked` carry IDs, the link type and the reason only.
  - A delegation gives the delegate no authority yet. Authorization (Plan 3) will define and enforce delegate scopes.
  - Two people who accept each other's invites at the same moment both succeed: the limit lock no longer blocks a foreign-key check.
- **aalai-dev-console 0.17.0:** the Dependents tab invites, accepts, lists and ends family delegates. "What's built" makes an invite and cancels it, without showing its code.

## [0.3.0-alpha.4] - 2027-01-01

Plan 4a, Task 4: guardians add minors.

### Added
- **aalai-user-profile 0.4.0:** a guardian adds a minor (`POST /v1/users/me/dependents`), lists them (`GET /v1/users/me/dependents`) and edits a minor's account (`PATCH /v1/users/me/dependents/{link_id}`).
  - A minor is a real AALAI identity, minted by identity with no email or mobile, so it cannot sign in.
  - The guardian check goes through a `GuardianVerifier`. The Phase 1 verifier needs a verified mobile and a self-declaration, and refuses to run in production.
  - An `Idempotency-Key` makes a double tap add one child. The key is stored only as a hash.
  - A guardian can have up to 10 dependents. If identity is down, the answer is 503 and nothing is written.
  - `dependent.linked` carries IDs only. Every add and edit is audited, and the minor's ID stays out of audit details.
- **aalai-identity 0.8.0:** user-profile may create a user identity with no identifier. `GET /internal/v1/identities/{id}` lists which contact types are verified, never their values.
- **aalai-dev-console 0.16.0:** a "Dependents" tab adds, lists and edits minors.

### Changed
- **aalai-gateway 0.2.1:** the unused `/v1/dependents` route to identity is removed. Dependents live under `/v1/users/me/dependents`, which goes to user-profile.

## [0.3.0-alpha.3] - 2026-12-31

Plan 4a, Task 3: vault-section metadata for data-vault.

### Added
- **aalai-user-profile 0.3.0:** `PUT /internal/v1/vault-sections` records which vault section changed and its version. Only data-vault may call it.
  - Sections are a closed list: basic, lifestyle, shopping, location and family.
  - data-vault supplies the version, so a retry is harmless. The same version again changes nothing; an older one is 409 `stale_version`.
  - A change emits `vault.section_updated` with the identity, the section and the version, never a value. It is audited.
  - `GET /v1/users/me` and the edit replies list the sections with their versions.
- **aalai-dev-console 0.15.0:** a "Vault sections" tab records a section acting as data-vault.

## [0.3.0-alpha.2] - 2026-12-31

Plan 4a, Task 2: editing account data and communication preferences.

### Added
- **aalai-user-profile 0.2.0:** `PATCH /v1/users/me` edits the display name and preferred language; `PATCH /v1/users/me/preferences` edits channels, quiet hours and notification opt-outs.
  - Display names are trimmed and stored in NFC, 1–100 characters. Control, invisible, line-breaking and direction-changing characters are refused, and a name needs at least one letter or digit; the joiners that Indic and Persian names need are kept.
  - Languages are BCP 47 tags such as `ta-IN` or `zh-Hant-TW`, with their case normalised.
  - Channels: in-app, email, SMS, WhatsApp and push. Quiet hours take a start, an end (overnight allowed) and a real time zone.
  - Security notices cannot be opted out of (422 `security_always_delivered`).
  - Two edits of different fields at the same moment both survive. An edit that changes nothing sends no event.
  - Each change emits `profile.updated` with the changed field names only, and is audited with field names only.
- **aalai-dev-console 0.14.0:** the "User profile" tab edits the account and preferences (the raw form gains PATCH). "What's built" checks the account and a preferences edit.

## [0.3.0-alpha.1] - 2026-12-31

Plan 4a, Task 1: the user-profile service (PF-03).

### Added
- **aalai-user-profile 0.1.0** (new, port 8103): a person's account.
  - It is created when identity's `user.registered` event arrives, or on the person's first request if that comes first. It is created once, even when two first requests race, and its creation is audited.
  - `GET /v1/users/me` shows the AALAI ID, display name, preferred language and communication preferences. The defaults: English; in-app, email and SMS; no quiet hours; no opt-outs.
  - Email and mobile are not repeated here: they stay with identity (`/v1/identity/me`).
  - Account data is encrypted at rest, and each row is bound to its identity.
  - Only the person themselves may use these routes: a token held by an application, an agent or a delegate gets 403 `user_required`.
- **aalai-dev-console 0.13.0:** a "User profile" tab reads the account through the gateway.

### Changed
- `scripts/dev.sh` starts user-profile after authentication and before the gateway, and CI installs it.

## [0.2.0] - 2026-12-31

Plan 2 complete: identity and authentication, merged to `main`. This release adds the fixes from the whole-branch final review.

### Security
- **aalai-common 0.3.1:** a mobile number written with the trunk zero (`+91 0 98765 43210`, `+91 (0) …`, `0091 0 …`) is the same person as `+91 98765 43210`; a `+91` number must be 10 digits starting 6–9.
- **aalai-authentication 0.8.0 / aalai-identity 0.7.0:** removing an email or mobile is a factor change. It moved from `DELETE /v1/identity/me/identifiers/{id}` to `DELETE /v1/auth/identifiers/{id}`, behind the same rule as adding one (a recent, non-QR sign-in; MFA once a second factor exists). Identity removes it through an internal endpoint only authentication may call. The old public route is gone.
- **aalai-authentication 0.8.0:** one network can no longer block a person's sign-in codes: the 5-per-15-minutes budget and the 30 s cooldown count per address and client IP; a cap of 30 codes per address per hour across all IPs remains and raises a high-severity `otp_flood` alert.

### Fixed
- **aalai-authentication 0.8.0:** a person with a passkey but no authenticator app who signs in by one-time code also gets a recovery-only `mfa_token`, so after losing the passkey they can recover by a second email or mobile and replace it. The session that adds an account's first passkey or TOTP may make recovery codes within the next 10 minutes.
- **aalai-dev-console 0.12.0:** the Services tab says "not built yet (Plan N)" for services that are planned, not "down"; "My account" removes identifiers through the new route; the Recovery tab keeps a recovery-only token.

### Documentation
- The plan records the moved route, the per-IP code limits and the client-assertion audience (the issuer).

## [0.2.0-alpha.15] - 2026-12-31

Plan 2, Task 14. No component changes: wiring checks and tests.

### Tests
- Cross-service end-to-end tests through the gateway, on real processes with throwaway Postgres and Redis:
  - register with a one-time code, then read the identity; the audit chain records it, verifies, and holds no personal fields;
  - after sign-out the old token is refused at identity, audit and authentication on the next request (measured 15–21 ms; the bound is 1 s);
  - revoking a device signs out that device by the event path (about 0.85 s; the bound is 10 s) and leaves the person's other devices signed in;
  - QR login end to end; a passkey registered and used through the gateway;
  - one person signing in to two applications gets the same AALAI ID and DID in both.
- A service-boundary test: every service and the gateway import only the standard library, third-party packages, `aalai-common` and their own package.

### Documentation
- README: the e2e stack and how to run it.

## [0.2.0-alpha.14] - 2026-12-31

Plan 2, Task 13b (added at the owner's request: one simple test application that shows what is built).

### Added
- **aalai-dev-console 0.11.0:** a "What's built" page, the console's first tab.
  - It lists every component with its version, the planned components, and every delivered feature grouped by component, read from `FEATURES.md` (`GET /api/features`).
  - "Run all checks" tests the running platform through the gateway: services up (planned ones shown as planned), discovery, signing keys, the platform DID, sign-in by one-time code with a new `@example.test` person, profile, credentials, card, sessions, recovery codes (counted, never shown), QR login, refresh, sign-out (the old token must then be refused) and the audit chain.
  - Tokens from a run stay in memory for that run and never reach the history panel. Checks that need a person (passkeys, TOTP, approving a QR code, recovery, OIDC) are listed with the tab to try them in.

## [0.2.0-alpha.13] - 2026-12-31

Plan 2, Task 13.

### Added
- **aalai-authentication 0.7.0:** an OpenID Connect provider for third-party applications.
  - Authorization code flow with PKCE (S256 only): `GET`/`POST /v1/oauth/authorize`, `POST /v1/oauth/token`, `GET /v1/oauth/userinfo`; discovery at `/.well-known/openid-configuration` lists them.
  - Codes work once; a replayed code also ends the session it produced. Errors at `/authorize` are never redirected.
  - ID tokens (ES256) carry `sub`, `aud` = the client, `nonce`, `auth_time` and `amr`; the only scope is `openid`, and it is kept on refresh. An application's sessions refresh only at `/v1/oauth/token`.
  - Client credentials for applications and agents with a registered key: `private_key_jwt` assertions (`iss` = `sub` = the client, `aud` = the issuer, at most 5 minutes, `jti` used once); a 600 s token with no refresh token.
- **aalai-dev-console 0.10.0:** an "OIDC" section: authorize, exchange the code, userinfo, and client credentials signed in the browser.

### Security
- **aalai-common 0.3.0:** a person's token held by an application is refused on SELF, TENANT and PLATFORM routes (403 `user_required`) unless a route opts in; only userinfo and logout do. A client's own client-credentials token is not affected.
- **aalai-identity 0.6.0:** registering or listing applications and agents refuses tokens issued to an application.
- Session list and sign-out of one or all sessions refuse tokens issued to an application.
- The client assertion's audience must be exactly the issuer, as one string.

## [0.2.0-alpha.12] - 2026-12-31

Plan 2, Task 12.

### Added
- **aalai-authentication 0.6.0:** account recovery (`POST /v1/auth/recovery/verify`) for a person who lost a second factor.
  - By a second channel: after a correct one-time code to one identifier, a recovery code sent (`/v1/auth/otp/send`, purpose `recovery`, bound to the sign-in's `mfa_token`) to a *different* verified email or mobile of the same account. One channel alone never gets past TOTP.
  - Or by a recovery code with the account's identifier.
  - On success every session of the account ends, a new session with amr `recovery` starts (never `mfa`), and a high-severity `account_recovered` security event is raised. A recovered session may remove the lost factor and set up new ones.
  - Every failure is the same 401 `recovery_failed`, whether or not the account exists; 5 failures per identifier and IP, or 10 per IP, in an hour → 429.
- **aalai-dev-console 0.9.0:** a "Recovery" section for both recovery routes.

### Security
- Adding an email or mobile to an account is now a factor change: it needs a sign-in from the last 10 minutes that was not made by QR, and MFA once the account has a second factor.
- Recovery codes are tied to the session that made them; when an account gains its first second factor, codes made in any other session stop working.

## [0.2.0-alpha.11] - 2026-12-31

Plan 2, Task 11.

### Added
- **aalai-authentication 0.5.0:** QR login.
  - A browser asks for a QR session (`POST /v1/auth/qr/session`, 120 s) and shows its signed payload; a signed-in phone inspects it (which app, which browser, from where), then approves or denies it.
  - The browser polls with a secret only it holds and gets tokens exactly once, even when polls race. A wrong secret and an unknown session give the same 404.
  - The payload is an ES256 JWS bound to a nonce; nonce and poll secret are kept only as SHA-256. Forged, foreign or tampered payloads are one 400 `invalid_qr`.
  - The new session ends no later than the approving session, and nothing is issued if the approver has signed out in the meantime.
  - Audit: session created, approved, denied and tokens issued, plus the sign-in itself; never the requester's IP or browser in audit details, events or logs.
- **aalai-dev-console 0.8.0:** a "QR login" section that plays both sides: create and poll as the browser, inspect and approve or deny as the signed-in person.

### Security
- A token issued to an application is never treated as the person: approving QR codes and managing sign-in factors need the person's own AALAI session.
- A session started by QR login cannot add a first sign-in factor; the person signs in with a code or a passkey first.

## [0.2.0-alpha.10] - 2026-12-31

Plan 2, Task 10.

### Added
- **aalai-authentication 0.4.0:**
  - TOTP as an optional second factor: enrol, confirm with an authenticator app (±30 s, a used code cannot be replayed); the secret is stored encrypted;
  - once TOTP is confirmed, a one-time-code sign-in asks for a second step (`/v1/auth/mfa/verify`) with a TOTP or a recovery code, and only then issues tokens with `mfa`;
  - recovery codes: 10 single-use codes, shown once and stored only as HMACs; regenerating them revokes the old set;
  - 10 wrong second-factor codes for one account in an hour lock that step for 15 min and raise a high-severity security alert;
  - once an account has a second factor, adding, replacing or removing a factor needs an MFA session; adding the first one needs a sign-in from the last 10 minutes.
- **aalai-dev-console 0.7.0:** an "MFA" section for TOTP, recovery codes and the second sign-in step.

### Changed
- New dependency: `pyotp` 2.9.

## [0.2.0-alpha.9] - 2026-12-31

Plan 2, Task 9.

### Added
- **aalai-authentication 0.3.0:**
  - passkeys (WebAuthn): register one while signed in, and sign in with it without typing an identifier (`/v1/auth/passkeys/...`); a passkey sign-in counts as MFA (`amr` `passkey`, `mfa`);
  - user verification and a resident key are required; the site and allowed origins come only from settings, and each challenge works once;
  - every refused passkey sign-in gets the same 401 `passkey_invalid`, and a passkey whose counter goes backwards is refused; passkey login options reveal nothing about accounts;
  - `GET /v1/auth/authenticators` lists your passkeys, and `DELETE /v1/auth/authenticators/{id}` removes one;
  - the OTP and passkey sign-ins finish through one shared step (device check, new-device event, session).
- **aalai-dev-console 0.6.0:** a "Passkeys" section to register, sign in, list and remove passkeys; open the console at http://localhost:3199 for passkeys.

### Changed
- New dependency: `webauthn` 3.1 (py_webauthn).

## [0.2.0-alpha.8] - 2026-12-31

Plan 2, Task 8.

### Added
- **aalai-authentication 0.2.0:**
  - passwordless sign-in with a one-time code by mobile or email (`/v1/auth/otp/send`, `/v1/auth/otp/verify`); sending a code answers the same whether or not an account exists;
  - registration after a verified code (`/v1/users/register`), and adding another email or mobile with a code (`/v1/auth/identifiers`);
  - codes are 6 digits, last 300 s and allow 5 tries; only an HMAC of the code and an encrypted destination are kept, and nothing is logged;
  - limits: per destination 5 sends per 15 min with a 30 s cooldown, per IP 30 sends per hour; 10 wrong codes from one IP lock that IP out of that destination for 15 min, without locking anyone else out, and raise a security alert;
  - a code and a registration token work once, even when two requests race;
  - a new device at sign-in raises a low-severity security event; a suspended account is refused after the code;
  - a dev inbox (`POST /v1/auth/dev/inbox`) outside production; the service refuses to start in production until a real sender arrives (Plan 8).
- **aalai-dev-console 0.5.0:** sign in and register with a code from the dev inbox, then use "My account". The tokens stay in the page's memory only, and refresh and sign-out buttons are included.

## [0.2.0-alpha.7] - 2026-12-31

Plan 2, Task 7.

### Added
- **aalai-authentication 0.1.0 (new, PF-02, port 8102):**
  - token signing keys, created once, with a public key set at `/.well-known/jwks.json`; a newly added key starts signing only after every service has had time to fetch it;
  - OpenID discovery at `/.well-known/openid-configuration`, with every URL taken from settings, never from request headers;
  - access tokens (ES256, 600 s, `typ` `at+jwt`) that always carry a session id and no personal values;
  - sessions with refresh tokens that rotate on every use and are stored only as hashes: 30 days idle, 90 days at most; a token reused within 5 s gets 409, and a later reuse ends the whole session and raises a security event;
  - refresh by body or by an `aalai_rt` cookie (HttpOnly, SameSite=Strict, limited to the token path);
  - logout, listing your own sessions, and ending one or all of them; revocation reaches every service before the database changes, and fails closed (503) when the session store is down;
  - a revoked device ends that device's sessions, and a sweeper ends expired and idle sessions.
- **aalai-dev-console 0.4.0:** a "Sessions & tokens" section with the discovery document, the key set and a refresh form.
- `scripts/dev.sh`, CI and the end-to-end tests now include the authentication service.

## [0.2.0-alpha.6] - 2026-12-31

Plan 2, Task 6.

### Added
- **aalai-identity 0.5.0:**
  - applications (`app_`) and agents (`agt_`) are identities with their own DIDs: the `did:key` of the application's key or the agent's signing key, else a `did:web`;
  - `POST`/`GET /v1/applications`, `GET /v1/applications/{id}`, `POST`/`GET /v1/agents` and `GET /v1/agents/{id}`, for a signed-in person acting directly (not an agent, an application or a delegate), who sees only their own;
  - registering a key needs a proof signed with it (`key_proof`), so nobody can claim someone else's key; a key belongs to one identity only (409 `key_in_use`);
  - redirect URIs must be absolute `https` (plain `http` only for localhost), with no fragment or user info, 1 to 10 per application;
  - `GET /internal/v1/clients/{id}` for the authentication service;
  - the event `identity.created` and audit records for each registration, under the owner's pseudonym.
- **aalai-dev-console 0.3.0:** an "Applications & agents" section with a client lookup and an in-browser helper that makes a test key and its proof (the private key never leaves the page).

## [0.2.0-alpha.5] - 2026-12-31

Plan 2, Task 5.

### Added
- **aalai-identity 0.4.0:**
  - verifiable credentials: `AalaiVerifiedContact` VC-JWTs, one per verified identifier, without the contact value, plus a public `credentials:verify`;
  - the Digital Identity Card: `GET /v1/identity/me/card`, with a QR payload that lasts 300 s and has no audience, an NFC URI, and a public `card:verify`.
- **aalai-dev-console 0.2.0:** a "Credentials & card" tab for checking a pasted credential or card.

## [0.2.0-alpha.4] - 2026-12-31

Dev console, added at the user's request as Task 4a.

### Added
- **aalai-dev-console 0.1.0 (new, dev only):** a simple UI for testing the platform, on http://127.0.0.1:3199.
  - It shows service health and versions.
  - It has forms for identities, identifiers, devices, external links, DIDs and pseudonyms, and the audit chain check, plus raw requests and a call history.
  - It signs service tokens with the dev keys.
  - It refuses to run in production or off loopback, checks the Host header, accepts only JSON POSTs, refuses to be framed and uses a strict content policy.
- `scripts/dev.sh` now starts the identity service as well.

### Changed
- `tests/test_versions.py` also checks the components under `tools/`.

## [0.2.0-alpha.3] - 2026-12-31

Plan 2, Task 4.

### Added
- **aalai-identity 0.3.0:**
  - devices: `devices:touch` for the authentication service (the token is returned only for a new device and stored as SHA-256), plus `GET /v1/identity/me/devices` and `DELETE /v1/identity/me/devices/{id}`;
  - the events `device.registered` and `device.revoked`;
  - audit actions `identity.device.registered` and `identity.device.revoked`.
- **aalai-identity 0.3.0:** external identity links:
  - `POST /internal/v1/external-links:link` and `:resolve`, idempotent, with 409 `already_linked` when the record is already linked to another identity;
  - audit action `identity.external_link.created` records the system only.

### Changed
- **aalai-common 0.2.1:** the `httpx` and `httpcore` loggers are set to WARNING, so calls between services no longer log their URLs, which can contain identifiers.
- Plan 2 document: external links take their IDs in the request body, not in the URL.

## [0.2.0-alpha.2] - 2026-12-31

Plan 2, Task 3.

### Added
- **aalai-identity 0.2.0:** verified email and mobile identifiers:
  - encrypted at rest (AES-GCM, with the key labelled `identity:identifier:v1`) and found by blind index;
  - every spelling of one email or mobile maps to the same identity;
  - an identity can be created together with its first identifier, in one transaction;
  - internal endpoints for the authentication service to look up an identifier and to add one;
  - `GET /v1/identity/me` lists identifiers masked, and `DELETE /v1/identity/me/identifiers/{id}` removes one (the last one cannot be removed);
  - audit actions `identity.identifier.added` and `identity.identifier.removed` record the type only.

## [0.2.0-alpha.1] - 2026-12-31

This is the first pre-release of Plan 2 (identity and authentication), covering Tasks 0–2.

### Added
- **aalai-identity 0.1.0 (PF-01, new service):**
  - user and business AALAI IDs with `did:web` DIDs;
  - the platform DID document and one DID document per identity (404 for an unknown identity, 410 for a deleted one);
  - a pseudonym per identity, used by audit records;
  - `GET /v1/identity/me`, and publishing a user's public encryption key.
- **aalai-common 0.2.0:**
  - a master key with keys derived per purpose, AES-GCM field encryption and blind indexes;
  - one routine that creates key files once (mode 0600, never overwritten);
  - email and mobile normalisation and masking;
  - settings classes for each service.
- **aalai-audit 0.2.0:**
  - personal fields (actor, on behalf of, IP, user agent) are kept in a side table that can be erased;
  - when an identity is deleted, those fields are erased and the hash chain still verifies.
- **aalai-gateway 0.2.0:** `/.well-known/did.json` is routed to identity.
- Release bookkeeping: `VERSION`, `FEATURES.md`, this changelog, and `tests/test_versions.py`.

### Changed
- Platform routes now require `mfa` in the token's `amr` (403 `mfa_required` otherwise).
- When the session store is unreachable, requests fail closed with 503 `session_store_unavailable`.
- CI installs and tests the identity service.

## [0.1.0] - 2026-12-31

This is the Plan 1 foundation: the service framework, the API gateway, and the events and audit services.

### Added
- **aalai-common 0.1.0:**
  - IDs, a standard error envelope, settings and a key-value store;
  - one Postgres database per service, with a migrations runner and forced row-level security;
  - signed service-to-service calls;
  - user access-token verification and session revocation;
  - a transactional outbox, CloudEvents, an idempotent inbox and a unit of work;
  - access classes, request-audit middleware and a service app factory.
- **aalai-events 0.1.0 (PF-11):**
  - an event log, subscriptions and first-in, first-out delivery per subscriber;
  - retries with backoff, and dead letters.
- **aalai-audit 0.1.0 (PF-12):** an append-only audit log chained by hash, with a verify endpoint and a "my activity" view.
- **aalai-gateway 0.1.0:**
  - a single public entry point that routes requests by path prefix;
  - internal APIs are blocked, and headers that clients could spoof are stripped.
- Tooling: a local runner (`scripts/dev.sh`), cross-service end-to-end tests and CI.

[0.3.0]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.7...v0.3.0
[0.3.0-alpha.7]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.6...v0.3.0-alpha.7
[0.3.0-alpha.6]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.5...v0.3.0-alpha.6
[0.3.0-alpha.5]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.4...v0.3.0-alpha.5
[0.3.0-alpha.4]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.3...v0.3.0-alpha.4
[0.3.0-alpha.3]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.2...v0.3.0-alpha.3
[0.3.0-alpha.2]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.3.0-alpha.1...v0.3.0-alpha.2
[0.3.0-alpha.1]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0...v0.3.0-alpha.1
[0.2.0]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.15...v0.2.0
[0.2.0-alpha.15]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.14...v0.2.0-alpha.15
[0.2.0-alpha.14]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.13...v0.2.0-alpha.14
[0.2.0-alpha.13]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.12...v0.2.0-alpha.13
[0.2.0-alpha.12]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.11...v0.2.0-alpha.12
[0.2.0-alpha.11]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.10...v0.2.0-alpha.11
[0.2.0-alpha.10]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.9...v0.2.0-alpha.10
[0.2.0-alpha.9]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.8...v0.2.0-alpha.9
[0.2.0-alpha.8]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.7...v0.2.0-alpha.8
[0.2.0-alpha.7]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.6...v0.2.0-alpha.7
[0.2.0-alpha.6]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.5...v0.2.0-alpha.6
[0.2.0-alpha.5]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.4...v0.2.0-alpha.5
[0.2.0-alpha.4]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.3...v0.2.0-alpha.4
[0.2.0-alpha.3]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.2...v0.2.0-alpha.3
[0.2.0-alpha.2]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.2.0-alpha.1...v0.2.0-alpha.2
[0.2.0-alpha.1]: https://github.com/mrachariyaai/aalai_user_management-/compare/v0.1.0...v0.2.0-alpha.1
[0.1.0]: https://github.com/mrachariyaai/aalai_user_management-/releases/tag/v0.1.0
