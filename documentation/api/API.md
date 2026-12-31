# AALAI Platform APIs at 0.3.0-alpha.6

Generated from the services' code by `scripts/build_api_collection.py`. 73 endpoints.

- **Public and signed-in routes** are called through the gateway, `http://127.0.0.1:8100`, with `Authorization: Bearer <access token>` where the route needs a signed-in person.
- **Internal routes** are refused by the gateway. Only platform services call them, with a service token; in development the dev console's proxy (`POST http://127.0.0.1:3199/api/call`, with `"as": "<service>"`) signs one.
- **Postman:** import `AALAI-Platform.postman_collection.json` and `AALAI-Platform-dev.postman_environment.json`, then run the "Start here" folder.

## PF-01 Identity (`identity`, port 8101, 26 endpoints)

| Method | Path | Who may call | What it does |
| --- | --- | --- | --- |
| GET | `/.well-known/did.json` | Public: no token | The platform's DID document (did:web): the public keys that verify the credentials and cards AALAI signs. |
| GET | `/id/{ulid}/did.json` | Public: no token | A person's or business's DID document (did:web), with the encryption key they published, if any. 410 once the identity is deleted. |
| GET | `/v1/identity/me` | The signed-in person (Bearer token) | The person's identity and their identifiers, masked. Identifiers are added and removed through authentication (``/v1/auth/identifiers``): each signs in and recovers the account. |
| GET | `/v1/identity/me/devices` | The signed-in person (Bearer token) | The devices the person is signed in on, oldest first. |
| DELETE | `/v1/identity/me/devices/{device_id}` | The signed-in person (Bearer token) | Revoke one of the person's devices: authentication then ends the sessions on it. |
| PUT | `/v1/identity/me/encryption-key` | The signed-in person (Bearer token) | Publish the person's public encryption key (a P-256 JWK) in their DID document. |
| GET | `/v1/identity/me/credentials` | The signed-in person (Bearer token) | Credentials are signed afresh on each call; none is stored. |
| POST | `/v1/identity/credentials:verify` | Public: no token | Check a verifiable credential AALAI issued: valid or not, with its type, subject, issuer and expiry. |
| GET | `/v1/identity/me/card` | The signed-in person (Bearer token) | The person's AALAI card: their AALAI ID, DID and verified contact types, as a signed QR payload and an NFC link. |
| POST | `/v1/identity/card:verify` | Public: no token | Check a card's QR payload: valid or not, and whose card it is. |
| GET | `/v1/applications` | The signed-in person (Bearer token) | The applications (OAuth clients) the person registered. |
| POST | `/v1/applications` | The signed-in person (Bearer token) | Register an application the person owns: a public client, or a confidential one with its public key and a key proof. |
| GET | `/v1/applications/{client_id}` | The signed-in person (Bearer token) | One of the person's applications. |
| GET | `/v1/agents` | The signed-in person (Bearer token) | The agents the person registered. |
| POST | `/v1/agents` | The signed-in person (Bearer token) | Register an agent the person owns, with its public signing and encryption keys and a key proof. |
| GET | `/v1/agents/{agent_id}` | The signed-in person (Bearer token) | One of the person's agents. |
| POST | `/internal/v1/identities` | Internal: authentication, business-profile, user-profile | A new identity. user-profile creates a guardian's minor: a person with no identifier, so with no way to sign in. It may create nothing else. |
| POST | `/internal/v1/identifiers:lookup` | Internal: authentication | Which identity holds a mobile number or email address, and its status. |
| POST | `/internal/v1/identities/{identity_id}/identifiers` | Internal: authentication | Add a mobile number or email address to an identity. |
| DELETE | `/internal/v1/identities/{identity_id}/identifiers/{credential_id}` | Internal: authentication | Remove one of the identity's identifiers: ``{"type"}`` of the one removed. Each identifier signs in and recovers the account, so removing one is a factor change: the person asks authentication (``DELETE /v1/auth/identifiers/{id}``), which guards it. 404 if the identifier is not this identity's; 409 ``last_identifier`` for its last one. A removed primary is replaced by the oldest remaining identifier of its type. |
| POST | `/internal/v1/identities/{identity_id}/devices:touch` | Internal: authentication | Record a sign-in on a device: a new device gets an id and a device token, shown once. |
| POST | `/internal/v1/external-links:link` | Internal: any platform service | Link an id in another system (an ERP or CRM customer id) to an identity. |
| POST | `/internal/v1/external-links:resolve` | Internal: any platform service | Which identity an id in another system is linked to. |
| GET | `/internal/v1/identities/{identity_id}` | Internal: any platform service | ``verified`` lists the types of the identity's identifiers (email, then mobile), never their values. |
| GET | `/internal/v1/clients/{client_id}` | Internal: authentication | An application or agent as authentication needs it to sign it in: kind, status, client type, redirect URIs and keys. |
| POST | `/internal/v1/pseudonyms:compute` | Internal: any platform service | Stable pseudonyms (keyed hashes) for identities, for records that must not name the person. |

## PF-02 Authentication (`authentication`, port 8102, 32 endpoints)

| Method | Path | Who may call | What it does |
| --- | --- | --- | --- |
| GET | `/.well-known/jwks.json` | Public: no token | The public keys that verify AALAI access and ID tokens. |
| GET | `/.well-known/openid-configuration` | Public: no token | OpenID Connect discovery: the issuer, its endpoints and what they support. |
| POST | `/v1/auth/token` | Public: no token | The refresh token in the body, or the ``aalai_rt`` cookie; the next one goes back the same way. |
| POST | `/v1/auth/logout` | The signed-in person (Bearer token) | End this session: its tokens stop working. An application's token may log out too. |
| GET | `/v1/auth/sessions` | The signed-in person (Bearer token) | The person's sessions that can still be used; ``current`` is the one this token belongs to. |
| DELETE | `/v1/auth/sessions/{session_id}` | The signed-in person (Bearer token) | End one of the person's sessions. |
| POST | `/v1/auth/sessions:revoke-all` | The signed-in person (Bearer token) | Sign out every session of the person; by default all but the current one. |
| POST | `/v1/auth/otp/send` | Public: no token | The same answer whether or not the destination has an account: identity is never asked. A code for ``recovery`` needs a live MFA token (401 ``recovery_failed`` otherwise) and works only with it. It is sent to whichever destination is named, alike: only another verified identifier of the token's account than its first factor recovers the account with it. Limits (``otp.OtpLimits``) are 429 ``rate_limited``, alike for every limit and every destination; the destination's cap for every IP together raises ``security.detected`` ``otp_flood`` (high). |
| POST | `/v1/auth/otp/verify` | Public: no token | Sign in with a code sent for ``signin``; a destination with no account gets a registration token. An account with a TOTP in use gets ``mfa_required`` and an MFA token instead of a session; one holding a passkey but no TOTP gets its session and a recovery-only MFA token beside it. |
| POST | `/v1/users/register` | Public: no token | Create the person's identity with the identifier their registration token proves, and sign in. |
| POST | `/v1/auth/identifiers` | The signed-in person (Bearer token) | Add the mobile number or email address a code sent for ``add_identifier`` proves. Each identifier signs in and recovers the account, so adding one is a factor change (``factors.guard_factor_setup``): a session of the last 600 s that is not a QR sign-in's, and MFA (or recovery) once a second factor is held. A refused session spends no code. The check is a transaction of its own: identity adds the identifier, after it. |
| DELETE | `/v1/auth/identifiers/{identifier_id}` | The signed-in person (Bearer token) | Remove one of the person's mobile numbers or email addresses (an ``id`` that ``GET /v1/identity/me`` lists): 204. 404 if it is not one of theirs; 409 ``last_identifier`` for their last one. Each identifier signs in and recovers the account, so removing one is a factor change, guarded as adding one is (``factors.guard_factor_setup``): otherwise a stolen fresh token could add the thief's identifier and remove the person's own, and a session from one factor could end the second-channel recovery of a person holding a second factor. The check is a transaction of its own: identity removes the identifier, after it. |
| POST | `/v1/auth/passkeys/register/options` | The signed-in person (Bearer token) | Start adding a passkey: the WebAuthn options for the browser or phone. |
| POST | `/v1/auth/passkeys/register/verify` | The signed-in person (Bearer token) | Finish adding a passkey with the browser's or phone's answer. |
| POST | `/v1/auth/passkeys/login/options` | Public: no token | The same answer for everyone: nobody is named, and no account is looked at. |
| POST | `/v1/auth/passkeys/login/verify` | Public: no token | Sign in with the assertion a passkey made for the challenge; it names the person itself. |
| GET | `/v1/auth/authenticators` | The signed-in person (Bearer token) | The person's sign-in factors besides one-time codes: passkeys, the TOTP in use, recovery codes left. |
| DELETE | `/v1/auth/authenticators/{authenticator_id}` | The signed-in person (Bearer token) | Remove a passkey or the TOTP. Recovery codes go only as a set, when new ones are made. |
| POST | `/v1/auth/totp/enroll` | The signed-in person (Bearer token) | A new TOTP, in use once one of its codes confirms it. Its secret is shown here only. |
| POST | `/v1/auth/totp/confirm` | The signed-in person (Bearer token) | Put the enrolled TOTP in use with one of its codes, in place of the one in use: its status. If it is the person's first second factor, the recovery codes another session made end with it. |
| POST | `/v1/auth/recovery-codes` | The signed-in person (Bearer token) | Ten new recovery codes, shown here only, in place of the codes left. Once a second factor is held, by a multi-factor or recovery session, or by the session that added the first second factor while it is new: the person's own setup, a first passkey and then its codes. |
| POST | `/v1/auth/mfa/verify` | Public: no token | Complete a sign-in that asked for a second factor, with a TOTP code or a recovery code. A recovery-only MFA token completes none: 400 ``invalid_mfa_token``, and no attempt is counted. |
| POST | `/v1/auth/qr/session` | Public: no token | A QR session for this browser: the payload to show as a QR code, and the secret to poll with. |
| POST | `/v1/auth/qr/inspect` | The signed-in person (Bearer token) | Who asks to be signed in: the app, a summary of the browser, and its IP. Nothing is answered. |
| POST | `/v1/auth/qr/approve` | The signed-in person (Bearer token) | Approve or deny the sign-in a QR code asks for, as the signed-in person. |
| POST | `/v1/auth/qr/poll` | Public: no token | ``pending`` or ``denied``; once approved, the tokens, to this poll only. 404 ``not_found`` alike for an unknown QR session and a wrong poll secret; 410 ``qr_expired``, 410 ``qr_consumed``. A QR session is consumed before the sign-in is completed: if that then fails, the browser starts again with a new QR code, and nobody gets a second session. |
| POST | `/v1/auth/recovery/verify` | Public: no token | Recover the account: a session with amr ``["recovery"]``, every other session of it signed out. Any failure is 401 ``recovery_failed``, alike; 429 ``recovery_locked`` after too many. |
| GET | `/v1/oauth/authorize` | Public: no token | On to AALAI Access, which asks the signed-in person; the query is passed on as it came. |
| POST | `/v1/oauth/authorize` | The signed-in person (Bearer token) | The person allows ``client_id`` to sign them in: where to send their browser back, with a code. |
| POST | `/v1/oauth/token` | Public: no token | The OAuth 2.0 token endpoint (form-encoded): tokens for an authorization code and its PKCE verifier, a refresh token, or a confidential client's own credentials. |
| GET | `/v1/oauth/userinfo` | The signed-in person (Bearer token) | The bearer's AALAI ID and DID: the one SELF route, with logout, that an application's token reaches. |
| POST | `/v1/auth/dev/inbox` | Public: no token | Development only: the codes sent to a destination in the last hour, newest first. A destination with an ``@`` is an email address, anything else a mobile number. |

## PF-03 User Profile (`user-profile`, port 8103, 11 endpoints)

| Method | Path | Who may call | What it does |
| --- | --- | --- | --- |
| GET | `/v1/users/me` | The signed-in person (Bearer token) | The person's account. Created here if their registration has not arrived (or never will). |
| PATCH | `/v1/users/me` | The signed-in person (Bearer token) | Change the person's display name or preferred language. |
| PATCH | `/v1/users/me/preferences` | The signed-in person (Bearer token) | Change how the person is reached: channels, quiet hours, and the optional notices they opt out of (security notices always deliver). |
| POST | `/v1/users/me/dependents` | The signed-in person (Bearer token) | Add a minor: identity mints their AALAI ID, with no identifier, and the caller becomes their guardian. 201 with the new link, or 200 with the link that an earlier request with the same Idempotency-Key made. |
| GET | `/v1/users/me/dependents` | The signed-in person (Bearer token) | The minors the caller is the guardian of, in the order they were added. |
| PATCH | `/v1/users/me/dependents/{link_id}` | The signed-in person (Bearer token) | Edit the account of a minor the caller is the guardian of. 404 for a link that is not the caller's, is no longer active or is not a guardian link. |
| GET | `/v1/users/me/delegations` | The signed-in person (Bearer token) | The caller's delegates, the people the caller is a delegate of, and the caller's open invites, never a code. |
| POST | `/v1/users/me/delegations` | The signed-in person (Bearer token) | A one-time code for the person the caller chooses as a family delegate. It is shown here, and never again. |
| POST | `/v1/users/me/delegations:accept` | The signed-in person (Bearer token) | Become the family delegate of the person whose invite this code opens. |
| DELETE | `/v1/users/me/delegations/{id}` | The signed-in person (Bearer token) | End a delegation the caller is on (its ``dep_`` ID), or cancel an open invite of the caller's (its ``dli_`` ID). 404 for any other ID, a malformed one included. |
| PUT | `/internal/v1/vault-sections` | Internal: data-vault | data-vault reports that a section of a person's vault now stands at ``version``. |

## PF-11 Events (`events`, port 8111, 2 endpoints)

| Method | Path | Who may call | What it does |
| --- | --- | --- | --- |
| POST | `/internal/v1/events:publish` | Internal: any platform service | Publish events (CloudEvents) the calling service is the source of; each is queued for the services subscribed to its type. |
| PUT | `/internal/v1/subscriptions/{subscriber}` | Internal: any platform service | Set the event types a service hears: its whole list. |

## PF-12 Audit (`audit`, port 8112, 2 endpoints)

| Method | Path | Who may call | What it does |
| --- | --- | --- | --- |
| GET | `/v1/audit/events` | The signed-in person (Bearer token) | Audit records where the signed-in caller is the actor, newest first. |
| GET | `/internal/v1/audit/verify` | Internal: any platform service | Check that the audit log's hash chain, and the chain of its erasable personal details, are unbroken: where the first break is, if any. |

## Event subscriptions

Registered by each service when it starts: audit: audit.recorded, identity.deleted; authentication: device.revoked; user-profile: user.registered.

## Health

Every service answers `GET /healthz` and `GET /readyz` on its own port. The gateway's `GET /readyz` lists every service as up or down.
