#!/usr/bin/env python3
"""Build the AALAI platform's Postman collection, its dev environment and an endpoint list (API.md).

Everything comes from the code: each service's OpenAPI document, built from its app with throwaway keys
(no running stack, database or network), the access class AALAI puts on every operation
(``x-aalai-access``), and, from the source, which services an internal route allows and what each
service subscribes to. Run it with the platform's virtualenv, from anywhere:

    .venv/bin/python scripts/build_api_collection.py           # writes documentation/api/
    .venv/bin/python scripts/build_api_collection.py --check   # exit 1 if API.md no longer matches the code

Public and signed-in routes go through the gateway, the platform's only public entry point. Internal
routes need a service token, so the collection sends them through the dev console's proxy, which signs
one for the calling service ("as"). Nothing here works outside the dev stack: the sign-in codes come
from the dev inbox, which never runs in production.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import re
import sys
import tempfile
import typing
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT = REPO / "documentation" / "api"
COLLECTION_FILE = "AALAI-Platform.postman_collection.json"
ENVIRONMENT_FILE = "AALAI-Platform-dev.postman_environment.json"
GATEWAY, CONSOLE = "http://127.0.0.1:8100", "http://127.0.0.1:3199"
REDIRECT_URI = "http://127.0.0.1:8765/callback"  # plain http is allowed only for loopback redirect URIs
SERVICES = {  # service: (dev port, folder title)
    "identity": (8101, "PF-01 Identity"),
    "authentication": (8102, "PF-02 Authentication"),
    "user-profile": (8103, "PF-03 User Profile"),
    "events": (8111, "PF-11 Events"),
    "audit": (8112, "PF-12 Audit"),
}
# Who the collection acts as for an internal route open to every platform service.
DEFAULT_CALLER = {"identity": "user-profile", "user-profile": "data-vault", "events": "identity", "audit": "events"}
ACCESS_TEXT = {"public": "Public: no token", "self": "The signed-in person (Bearer token)",
               "internal": "Internal: platform services only"}
# A P-256 public key whose private half was thrown away when it was made: a valid sample, nothing more.
SAMPLE_JWK = {"kty": "EC", "crv": "P-256", "x": "7tMYyHfWwAyhKEOilCNVgheyI2xkANjqy1oMZG4BpWw",
              "y": "nCLdakmi_SmKlpdaFuvGZfJS4DdwF3BW8PwrtKwEu8M"}


def js(*lines: str) -> list[str]:
    return list(lines)


# Scripts. Each keeps what later requests need in collection variables.
MAKE_MOBILE = js(
    'if (!pm.variables.get("mobile")) {',
    '  let n = "+9198";',
    '  for (let i = 0; i < 8; i++) n += Math.floor(Math.random() * 10);',
    '  pm.collectionVariables.set("mobile", n);  // dev stack only: the code goes to the dev inbox, not to a phone',
    '}')
MAKE_EMAIL = js(
    'if (!pm.variables.get("email")) {',
    '  pm.collectionVariables.set("email", "dev-" + Date.now() + "@example.test");  // a reserved domain: never delivered',
    '}')
SAVE_OTP = js('const j = pm.response.json();', 'if (j.otp_id) pm.collectionVariables.set("otp_id", j.otp_id);')
SAVE_CODE = js('const codes = pm.response.json().codes || [];  // newest first',
               'if (codes.length) pm.collectionVariables.set("otp_code", codes[0].code);')
SAVE_TOKENS = js('const j = pm.response.json();',
                 'for (const k of ["access_token", "refresh_token", "session_id"]) if (j[k]) pm.collectionVariables.set(k, j[k]);')
SAVE_SIGN_IN = SAVE_TOKENS + js('pm.collectionVariables.set("registration_token", j.registration_token || "");',
                               '// With a TOTP in use the answer is {"status": "mfa_required", "mfa_token"}: see POST /v1/auth/mfa/verify.',
                               'pm.collectionVariables.set("mfa_token", j.mfa_token || "");')
SKIP_IF_REGISTERED = js('// Someone who already has an account was signed in by the previous request.',
                        'if (!pm.collectionVariables.get("registration_token")) pm.execution.skipRequest();')
SAVE_REGISTERED = SAVE_TOKENS + js('if (pm.response.code === 201) pm.collectionVariables.set("registration_token", "");')
SAVE_ME = js('const j = pm.response.json();',
             'if (j.id) {',
             '  pm.collectionVariables.set("identity_id", j.id);',
             '  pm.collectionVariables.set("ulid", j.id.slice(j.id.indexOf("_") + 1));  // the AALAI ID without its prefix',
             '}')
SAVE_IDENTIFIER = js('const j = pm.response.json();',
                     'if (j.credential_id) pm.collectionVariables.set("identifier_id", j.credential_id);')
MAKE_PKCE = js(
    'const cryptojs = require("crypto-js");',
    'const pick = (n) => {',
    '  const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";',
    '  let s = "";',
    '  for (let i = 0; i < n; i++) s += c[Math.floor(Math.random() * c.length)];',
    '  return s;',
    '};',
    'const verifier = pick(64);',
    'const challenge = cryptojs.SHA256(verifier).toString(cryptojs.enc.Base64)',
    '  .replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");',
    'pm.collectionVariables.set("code_verifier", verifier);',
    'pm.collectionVariables.set("code_challenge", challenge);',
    'pm.collectionVariables.set("oauth_state", pick(24));')
SAVE_OAUTH_CODE = js('const j = pm.response.json();',
                     'const m = /[?&]code=([^&]+)/.exec(j.redirect_to || "");',
                     'if (m) pm.collectionVariables.set("oauth_code", decodeURIComponent(m[1]));')
SAVE_APP_TOKEN = js('const j = pm.response.json();',
                    'if (j.access_token) pm.collectionVariables.set("app_access_token", j.access_token);')
SAVE_OAUTH_CLIENT = js('const j = pm.response.json();',
                       'if (j.client_id) pm.collectionVariables.set("oauth_client_id", j.client_id);')
SAVE_QR = js('const j = pm.response.json();',
             'for (const k of ["qr_session_id", "poll_secret", "qr_payload"]) if (j[k]) pm.collectionVariables.set(k, j[k]);')
SAVE_BROWSER_TOKEN = js('const j = pm.response.json();',
                        'if (j.access_token) pm.collectionVariables.set("browser_access_token", j.access_token);')
FRESH_INTERNAL_EMAIL = js('pm.collectionVariables.set("internal_email", "dev-internal-" + Date.now() + "@example.test");')
SECOND_INTERNAL_EMAIL = js('pm.collectionVariables.set("internal_email_2", "dev-internal-" + Date.now() + "-2@example.test");')
FRESH_EXTERNAL_ID = js('pm.collectionVariables.set("external_id", "cust-" + Date.now());  // links once, to one person')
ONLY_IF_ALLOWED = js(
    '// Replaces a real service\'s routing on the dev stack, so it runs only when you set allow_subscription_change',
    '// to "yes" (collection variables).',
    'if (pm.variables.get("allow_subscription_change") !== "yes") pm.execution.skipRequest();')
PRE = {  # (METHOD, path): pre-request script
    ("POST", "/internal/v1/identities"): FRESH_INTERNAL_EMAIL,
    ("POST", "/internal/v1/identities/{identity_id}/identifiers"): SECOND_INTERNAL_EMAIL,
    ("POST", "/internal/v1/external-links:link"): FRESH_EXTERNAL_ID,
    ("PUT", "/internal/v1/subscriptions/{subscriber}"): ONLY_IF_ALLOWED,
}
SAVE_INTERNAL = {  # (METHOD, path): what to keep from an internal answer; the console wraps it in {status, body}
    ("POST", "/internal/v1/identities"): js(
        'if (j.body && j.body.id) pm.collectionVariables.set("new_identity_id", j.body.id);'),
    ("POST", "/internal/v1/identities/{identity_id}/identifiers"): js(
        'if (j.body && j.body.credential_id) pm.collectionVariables.set("credential_id", j.body.credential_id);'),
}
SAVE_INVITE = js('const j = pm.response.json();',
                 'if (j.invite_id) pm.collectionVariables.set("invite_id", j.invite_id);',
                 'if (j.invite_code) pm.collectionVariables.set("invite_code", j.invite_code);  // shown only here')
MAKE_DELEGATE_EMAIL = js(
    'pm.collectionVariables.set("delegate_email", "dev-delegate-" + Date.now() + "@example.test");  // never delivered')
SAVE_DELEGATE_OTP = js('const j = pm.response.json();',
                       'if (j.otp_id) pm.collectionVariables.set("delegate_otp_id", j.otp_id);')
SAVE_DELEGATE_CODE = js('const codes = pm.response.json().codes || [];  // newest first',
                        'if (codes.length) pm.collectionVariables.set("delegate_otp_code", codes[0].code);')
SAVE_DELEGATE_SIGN_IN = js('const j = pm.response.json();',
                           'pm.collectionVariables.set("delegate_registration_token", j.registration_token || "");')
SAVE_DELEGATE_TOKEN = js('const j = pm.response.json();',
                         'if (j.access_token) pm.collectionVariables.set("delegate_access_token", j.access_token);')
SAVE_DELEGATION = js('const j = pm.response.json();',
                     'if (j.link_id) pm.collectionVariables.set("delegation_link_id", j.link_id);')
SAVE = {  # (METHOD, path): test script on the generic request
    ("POST", "/v1/auth/totp/enroll"): js(
        'const j = pm.response.json();',
        'if (j.authenticator_id) pm.collectionVariables.set("authenticator_id", j.authenticator_id);'),
    ("POST", "/v1/auth/recovery-codes"): js(
        'const c = pm.response.json().codes || [];  // shown once: keep them somewhere safe',
        'if (c.length) pm.collectionVariables.set("recovery_code", c[0]);'),
    ("POST", "/v1/auth/recovery/verify"): SAVE_TOKENS,
    ("POST", "/v1/auth/token"): SAVE_TOKENS,
    ("GET", "/v1/identity/me"): SAVE_ME,
    ("GET", "/v1/identity/me/credentials"): js(
        'const c = pm.response.json().credentials || [];',
        'if (c.length) pm.collectionVariables.set("vc", c[0]);'),
    ("GET", "/v1/identity/me/card"): js(
        'const j = pm.response.json();', 'if (j.qr_payload) pm.collectionVariables.set("card_payload", j.qr_payload);'),
    ("POST", "/v1/applications"): js(
        'const j = pm.response.json();', 'if (j.client_id) pm.collectionVariables.set("client_id", j.client_id);'),
    ("GET", "/v1/applications"): js(
        'const a = pm.response.json();',
        'if (Array.isArray(a) && a.length && !pm.collectionVariables.get("client_id"))',
        '  pm.collectionVariables.set("client_id", a[0].client_id);'),
    ("POST", "/v1/agents"): js(
        'const j = pm.response.json();', 'if (j.agent_id) pm.collectionVariables.set("agent_id", j.agent_id);'),
    ("GET", "/v1/agents"): js(
        'const a = pm.response.json();',
        'if (Array.isArray(a) && a.length && !pm.collectionVariables.get("agent_id"))',
        '  pm.collectionVariables.set("agent_id", a[0].agent_id || a[0].id);'),
    ("GET", "/v1/auth/sessions"): js(
        'const s = pm.response.json();',
        '// Another session than this one, and its device if this session is on a different one: ending those',
        '// leaves you signed in. With no other session both stay empty, and the requests that use them answer 404.',
        'const current = Array.isArray(s) ? s.find((x) => x.current) : null;',
        'const other = Array.isArray(s) ? s.find((x) => !x.current) : null;',
        'pm.collectionVariables.set("other_session_id", other ? other.id : "");',
        'pm.collectionVariables.set("other_device_id",',
        '  other && current && other.device_id !== current.device_id ? other.device_id : "");'),
    ("GET", "/v1/auth/authenticators"): js(
        'const j = pm.response.json();',
        'const id = (j.passkeys && j.passkeys.length && j.passkeys[0].id) || (j.totp && j.totp.id);',
        'if (id) pm.collectionVariables.set("authenticator_id", id);'),
    ("POST", "/v1/users/me/dependents"): js(
        'const j = pm.response.json();',
        'if (j.link_id) pm.collectionVariables.set("link_id", j.link_id);',
        'if (j.dependent) pm.collectionVariables.set("dependent_id", j.dependent.aalai_id);'),
    ("GET", "/v1/users/me/dependents"): js(
        'const d = pm.response.json().dependents || [];',
        'if (d.length && !pm.collectionVariables.get("link_id")) pm.collectionVariables.set("link_id", d[0].link_id);'),
}
EVIDENCE = {"method": "self_declaration", "adult": True, "guardian": True}
BODIES = {  # (METHOD, path): a body that works, where a sample made from the schema would not
    ("POST", "/v1/auth/token"): {"refresh_token": "{{refresh_token}}"},
    ("POST", "/v1/auth/sessions:revoke-all"): {"except_current": True},
    ("POST", "/v1/auth/totp/confirm"): {"code": "123456"},
    ("POST", "/v1/auth/mfa/verify"): {"mfa_token": "{{mfa_token}}", "method": "totp", "code": "123456"},
    ("POST", "/v1/auth/recovery/verify"): {"identifier": {"type": "mobile", "value": "{{mobile}}"},
                                           "recovery_code": "{{recovery_code}}"},
    ("POST", "/v1/auth/passkeys/register/verify"): {"credential": {}, "name": "My phone"},
    ("PUT", "/v1/identity/me/encryption-key"): {"jwk": SAMPLE_JWK},
    ("POST", "/v1/identity/credentials:verify"): {"credential": "{{vc}}"},
    ("POST", "/v1/identity/card:verify"): {"payload": "{{card_payload}}"},
    ("POST", "/v1/applications"): {"name": "Demo app", "client_type": "public", "redirect_uris": [REDIRECT_URI]},
    ("POST", "/v1/agents"): {"name": "Demo agent", "description": "Books appointments", "signing_jwk": SAMPLE_JWK,
                             "encryption_jwk": SAMPLE_JWK, "key_proof": "paste a key proof here"},
    ("PATCH", "/v1/users/me"): {"display_name": "Priya Raman", "preferred_language": "ta-IN"},
    ("PATCH", "/v1/users/me/preferences"): {
        "channels": ["in_app", "sms"], "quiet_hours": {"start": "22:00", "end": "07:00", "timezone": "Asia/Kolkata"},
        "notification_opt_outs": ["marketing"]},
    ("POST", "/v1/users/me/dependents"): {"display_name": "Aarav", "preferred_language": "ta-IN",
                                          "guardian_evidence": EVIDENCE},
    ("PATCH", "/v1/users/me/dependents/{link_id}"): {"display_name": "Aarav R"},
    ("POST", "/v1/users/me/delegations"): {},
    ("POST", "/v1/users/me/delegations:accept"): {"invite_code": "{{invite_code}}"},
    # Internal routes
    ("POST", "/internal/v1/identities"): {"kind": "user", "identifier": {"type": "email", "value": "{{internal_email}}"}},
    ("POST", "/internal/v1/identifiers:lookup"): {"type": "mobile", "value": "{{mobile}}"},
    ("POST", "/internal/v1/identities/{identity_id}/identifiers"): {"type": "email", "value": "{{internal_email_2}}"},
    ("POST", "/internal/v1/identities/{identity_id}/devices:touch"): {"name": "Postman", "platform": "dev"},
    ("POST", "/internal/v1/external-links:link"): {"system": "dev_crm", "external_id": "{{external_id}}",
                                                    "identity_id": "{{new_identity_id}}"},
    ("POST", "/internal/v1/external-links:resolve"): {"system": "dev_crm", "external_id": "{{external_id}}"},
    ("POST", "/internal/v1/pseudonyms:compute"): {"identity_ids": ["{{identity_id}}"]},
    ("PUT", "/internal/v1/vault-sections"): {"identity_id": "{{identity_id}}", "section": "lifestyle", "version": 1},
    ("POST", "/internal/v1/events:publish"): {"events": [
        {"id": "{{$guid}}", "source": "identity", "type": "dev.collection.ping", "data": {}}]},
}
NOTES = {  # (METHOD, path): what someone trying the request should know
    ("POST", "/v1/auth/token"): "Refresh tokens rotate: the new pair replaces the old one, which no longer works.",
    ("PUT", "/v1/identity/me/encryption-key"): "The sample is a valid P-256 public key whose private half was "
                                               "thrown away. Put your device's public key here.",
    ("POST", "/v1/agents"): "Needs the agent's public signing and encryption keys (P-256 JWKs) and a key proof "
                            "signed with the signing key: the dev console's Key proof tool "
                            f"({CONSOLE}) makes the key and signs the proof.",
    ("POST", "/v1/applications"): "A public client with a loopback redirect URI. A confidential client also "
                                  "sends its public key and a key proof, made with the dev console's Key proof tool.",
    ("POST", "/v1/auth/totp/confirm"): "Send the 6-digit code your authenticator app shows for the secret Enroll "
                                       "returned. Once it is confirmed, signing in asks for it too.",
    ("POST", "/v1/auth/mfa/verify"): "The second step of a sign-in once a TOTP is in use: Verify the code answers "
                                     "{\"status\": \"mfa_required\", \"mfa_token\"}, and the collection keeps the token.",
    ("POST", "/v1/auth/recovery/verify"): "Signs in with a recovery code (made by POST /v1/auth/recovery-codes) when "
                                          "the second factor is lost, or through a second channel. It signs every "
                                          "other session of the person out: the collection carries on with this one.",
    ("POST", "/v1/auth/passkeys/register/verify"): "A passkey needs a browser or phone (WebAuthn): the dev "
                                                   "console's Passkeys tab does the whole ceremony.",
    ("POST", "/v1/users/me/dependents"): "The guardian needs a verified mobile number (\"Start here\" signs in with "
                                         "one). The Idempotency-Key is new on each send: send the same key again "
                                         "and you get the same dependent, not a second one.",
    ("POST", "/v1/users/me/delegations"): "The code is in this answer only: it works once, within 72 hours. Give "
                                          "it to the person you trust, who accepts it signed in as themselves. "
                                          "Up to 10 delegates and 10 open invites.",
    ("POST", "/v1/users/me/delegations:accept"): "Send it signed in as the person who received the code. Your own "
                                                 "code is refused (409 cannot_delegate_to_self); an unknown, used, "
                                                 "cancelled or expired code answers 404.",
    ("DELETE", "/v1/users/me/delegations/{id}"): "A `dli_` ID cancels an open invite. A `dep_` ID ends a family "
                                                 "delegation: the adult revokes it, or the delegate resigns. Any other "
                                                 "ID answers 404.",
    ("POST", "/internal/v1/events:publish"): "A service may publish only events it is the source of. Subscribers "
                                             "act on real event types (identity.deleted makes audit erase that "
                                             "person's details): the sample's type has no subscriber.",
    ("PUT", "/internal/v1/subscriptions/{subscriber}"): "Replaces the service's whole subscription, and a service "
                                                         "manages only its own: a wrong list stops that service "
                                                         "hearing events. The sample sends user-profile's list as "
                                                         "its source registers it, and runs only when you set "
                                                         "allow_subscription_change to \"yes\".",
    ("POST", "/internal/v1/identities"): "authentication creates a new person with the identifier a code proved; "
                                         "user-profile creates a guardian's minor, with none. The internal requests "
                                         "below work on the identity this one makes, not on you.",
    ("DELETE", "/internal/v1/identities/{identity_id}/identifiers/{credential_id}"): "An identity keeps at least "
                                                                                     "one identifier (409 last_identifier).",
    ("POST", "/internal/v1/identities/{identity_id}/identifiers"): "authentication calls this only after a code "
                                                                    "has proved the identifier.",
    ("GET", "/v1/oauth/authorize"): "Sends the browser on to AALAI Access (a later plan). The request does not "
                                    "follow the redirect, so you can read where it points.",
}
PURPOSE = {  # (METHOD, path): what an operation does, where its OpenAPI document has no description
    ("GET", "/.well-known/did.json"): "The platform's DID document (did:web): the public keys that verify the "
                                      "credentials and cards AALAI signs.",
    ("GET", "/id/{ulid}/did.json"): "A person's or business's DID document (did:web), with the encryption key they "
                                    "published, if any. 410 once the identity is deleted.",
    ("GET", "/v1/identity/me/devices"): "The devices the person is signed in on, oldest first.",
    ("DELETE", "/v1/identity/me/devices/{device_id}"): "Revoke one of the person's devices: authentication then ends "
                                                        "the sessions on it.",
    ("PUT", "/v1/identity/me/encryption-key"): "Publish the person's public encryption key (a P-256 JWK) in their "
                                               "DID document.",
    ("POST", "/v1/identity/credentials:verify"): "Check a verifiable credential AALAI issued: valid or not, with its "
                                                 "type, subject, issuer and expiry.",
    ("GET", "/v1/identity/me/card"): "The person's AALAI card: their AALAI ID, DID and verified contact types, as a "
                                     "signed QR payload and an NFC link.",
    ("POST", "/v1/identity/card:verify"): "Check a card's QR payload: valid or not, and whose card it is.",
    ("GET", "/v1/applications"): "The applications (OAuth clients) the person registered.",
    ("POST", "/v1/applications"): "Register an application the person owns: a public client, or a confidential one "
                                  "with its public key and a key proof.",
    ("GET", "/v1/applications/{client_id}"): "One of the person's applications.",
    ("GET", "/v1/agents"): "The agents the person registered.",
    ("POST", "/v1/agents"): "Register an agent the person owns, with its public signing and encryption keys and a "
                            "key proof.",
    ("GET", "/v1/agents/{agent_id}"): "One of the person's agents.",
    ("POST", "/internal/v1/identifiers:lookup"): "Which identity holds a mobile number or email address, and its "
                                                 "status.",
    ("POST", "/internal/v1/identities/{identity_id}/identifiers"): "Add a mobile number or email address to an "
                                                                    "identity.",
    ("POST", "/internal/v1/identities/{identity_id}/devices:touch"): "Record a sign-in on a device: a new device gets "
                                                                      "an id and a device token, shown once.",
    ("POST", "/internal/v1/external-links:link"): "Link an id in another system (an ERP or CRM customer id) to an "
                                                  "identity.",
    ("POST", "/internal/v1/external-links:resolve"): "Which identity an id in another system is linked to.",
    ("GET", "/internal/v1/clients/{client_id}"): "An application or agent as authentication needs it to sign it in: "
                                                 "kind, status, client type, redirect URIs and keys.",
    ("POST", "/internal/v1/pseudonyms:compute"): "Stable pseudonyms (keyed hashes) for identities, for records that "
                                                 "must not name the person.",
    ("GET", "/.well-known/jwks.json"): "The public keys that verify AALAI access and ID tokens.",
    ("GET", "/.well-known/openid-configuration"): "OpenID Connect discovery: the issuer, its endpoints and what they "
                                                  "support.",
    ("POST", "/v1/auth/logout"): "End this session: its tokens stop working. An application's token may log out too.",
    ("DELETE", "/v1/auth/sessions/{session_id}"): "End one of the person's sessions.",
    ("POST", "/v1/auth/passkeys/register/options"): "Start adding a passkey: the WebAuthn options for the browser or "
                                                    "phone.",
    ("POST", "/v1/auth/passkeys/register/verify"): "Finish adding a passkey with the browser's or phone's answer.",
    ("POST", "/v1/oauth/token"): "The OAuth 2.0 token endpoint (form-encoded): tokens for an authorization code and "
                                 "its PKCE verifier, a refresh token, or a confidential client's own credentials.",
    ("PATCH", "/v1/users/me"): "Change the person's display name or preferred language.",
    ("PATCH", "/v1/users/me/preferences"): "Change how the person is reached: channels, quiet hours, and the "
                                           "optional notices they opt out of (security notices always deliver).",
    ("POST", "/internal/v1/events:publish"): "Publish events (CloudEvents) the calling service is the source of; "
                                             "each is queued for the services subscribed to its type.",
    ("PUT", "/internal/v1/subscriptions/{subscriber}"): "Set the event types a service hears: its whole list.",
    ("GET", "/internal/v1/audit/verify"): "Check that the audit log's hash chain, and the chain of its erasable "
                                          "personal details, are unbroken: where the first break is, if any.",
}
# Requests that end sessions or remove things: the collection's last folder, so that a whole run works.
RUN_LAST = [("DELETE", "/v1/auth/sessions/{session_id}"), ("DELETE", "/v1/identity/me/devices/{device_id}"),
            ("DELETE", "/v1/auth/identifiers/{identifier_id}"), ("DELETE", "/v1/auth/authenticators/{authenticator_id}"),
            ("POST", "/v1/auth/recovery/verify"), ("POST", "/v1/auth/sessions:revoke-all"), ("POST", "/v1/auth/logout")]
# The session and device to end are another one than this request's, so that you stay signed in until logout.
URL_OVERRIDE = {("DELETE", "/v1/auth/sessions/{session_id}"): "/v1/auth/sessions/{{other_session_id}}",
                ("DELETE", "/v1/identity/me/devices/{device_id}"): "/v1/identity/me/devices/{{other_device_id}}",
                ("GET", "/v1/audit/events"): "/v1/audit/events?limit=20",
                # Internal writes go to the identity POST /internal/v1/identities makes, not to the signed-in person.
                ("POST", "/internal/v1/identities/{identity_id}/identifiers"):
                    "/internal/v1/identities/{{new_identity_id}}/identifiers",
                ("DELETE", "/internal/v1/identities/{identity_id}/identifiers/{credential_id}"):
                    "/internal/v1/identities/{{new_identity_id}}/identifiers/{{credential_id}}",
                ("POST", "/internal/v1/identities/{identity_id}/devices:touch"):
                    "/internal/v1/identities/{{new_identity_id}}/devices:touch",
                ("GET", "/v1/oauth/authorize"): (
                    "/v1/oauth/authorize?client_id={{oauth_client_id}}&redirect_uri={{redirect_uri}}"
                    "&response_type=code&scope=openid&state={{oauth_state}}&code_challenge={{code_challenge}}"
                    "&code_challenge_method=S256")}


@contextlib.contextmanager
def service_apps():
    """Each service's app, built from its code with throwaway keys, for as long as the ``with`` lasts.

    Building an app connects to nothing; the database and Redis URLs point nowhere, so that a build that ever
    tried would fail here instead of reaching a shared server. ``env`` is "dev": the apps are the dev stack's,
    the dev inbox included.
    """
    from aalai_common.app import load_settings
    from aalai_common.config import ServiceDirectory
    from aalai_common.kv import MemoryKV
    from aalai_common.service_auth import generate_service_keys

    built = {p.parent.parent.name for p in REPO.glob("services/*/aalai_*/main.py")}
    if built - set(SERVICES):
        raise SystemExit("services missing from SERVICES (add each with its dev port and folder title): "
                         + ", ".join(sorted(built - set(SERVICES))))
    apps = {}
    with tempfile.TemporaryDirectory(prefix="aalai-api-") as tmp:
        keys = Path(tmp) / "keys"
        generate_service_keys(sorted(ServiceDirectory.load(REPO / "shared" / "security" / "services.json").names()),
                              keys)
        for service in SERVICES:
            main = importlib.import_module(f"aalai_{service.replace('-', '_')}.main")
            settings = load_settings(main.SERVICE_NAME, typing.get_type_hints(main.build_app)["settings"])
            settings = settings.model_copy(update={
                "env": "dev", "keys_dir": keys, "redis_url": "redis://127.0.0.1:1/0",
                "database_url": f"postgresql+psycopg:///aalaipf_unused?host={tmp}"})
            apps[service] = main.build_app(settings, kv=MemoryKV())
        yield apps


def openapi_documents() -> dict[str, dict]:
    """Each service's OpenAPI document (``service_apps``)."""
    with service_apps() as apps:
        return {service: app.openapi() for service, app in apps.items()}


def internal_callers() -> dict[tuple[str, str], list[str]]:
    """(METHOD, path) → the services an internal route allows, read from ``access(…, services=(…))``."""
    pat = re.compile(r'@\w+\.(get|post|put|patch|delete)\("(/internal/[^"]+)"[^)]*\)\s*\ndef \w+\((.*?)\):', re.S)
    found = {}
    for f in sorted(REPO.glob("services/*/aalai_*/*.py")):
        for m in pat.finditer(f.read_text()):
            listed = re.search(r"services=\(([^)]*)\)", m.group(3))
            if listed:
                found[(m.group(1).upper(), m.group(2))] = re.findall(r'"([a-z-]+)"', listed.group(1))
    return found


def subscriptions() -> dict[str, list[str]]:
    """Each service's event subscription, as its ``create_service(…, subscriptions=[…])`` registers it."""
    found = {}
    for f in sorted(REPO.glob("services/*/aalai_*/main.py")):
        m = re.search(r"subscriptions=\[([^\]]*)\]", f.read_text())
        if m:
            found[f.parent.parent.name] = re.findall(r'"([^"]+)"', m.group(1))
    return found


def sample(schema: dict, comps: dict, depth: int = 0):
    """A plausible example value for a JSON schema: a starting point to edit, not a fixture."""
    if depth > 6:
        return None
    if "$ref" in schema:
        return sample(comps[schema["$ref"].rsplit("/", 1)[1]], comps, depth + 1)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in schema:
            options = [s for s in schema[key] if s.get("type") != "null"]
            return sample(options[0], comps, depth + 1) if options else None
    if "enum" in schema:
        return schema["enum"][0]
    if schema.get("default") is not None:
        return schema["default"]
    kind = schema.get("type")
    if kind == "object":
        return {k: sample(v, comps, depth + 1) for k, v in schema.get("properties", {}).items()}
    if kind == "array":
        item = sample(schema.get("items", {}), comps, depth + 1)
        return [] if item is None else [item]
    return {"string": "string", "integer": 1, "number": 1, "boolean": True}.get(kind)


def postman_path(path: str) -> str:
    return re.sub(r"\{(\w+)\}", r"{{\1}}", path)


def item(name: str, method: str, url: str, *, body=None, form=None, auth="collection", headers=(), tests=(),
         pre=(), description: str = "", follow_redirects: bool = True) -> dict:
    """A Postman request. ``auth``: "collection" (the person's token), "none", or a variable holding a token."""
    req = {"method": method, "header": [{"key": k, "value": v} for k, v in headers], "url": url,
           "description": description}
    if body is not None:
        req["body"] = {"mode": "raw", "raw": json.dumps(body, indent=2, ensure_ascii=False),
                       "options": {"raw": {"language": "json"}}}
    elif form is not None:
        req["body"] = {"mode": "urlencoded", "urlencoded": [{"key": k, "value": v} for k, v in form.items()]}
    if auth == "none":
        req["auth"] = {"type": "noauth"}
    elif auth != "collection":
        req["auth"] = {"type": "bearer", "bearer": [{"key": "token", "value": "{{%s}}" % auth, "type": "string"}]}
    out = {"name": name, "request": req}
    events = [{"listen": listen, "script": {"type": "text/javascript", "exec": list(lines)}}
              for listen, lines in (("prerequest", pre), ("test", tests)) if lines]
    if events:
        out["event"] = events
    if not follow_redirects:
        out["protocolProfileBehavior"] = {"followRedirects": False}
    return out


class Catalog:
    """Every operation the services serve, and the Postman requests made from them."""

    def __init__(self):
        self.callers, self.subs = internal_callers(), subscriptions()
        self.ops = {}  # (METHOD, path) → (service, operation, component schemas)
        for service, doc in openapi_documents().items():
            comps = doc.get("components", {}).get("schemas", {})
            for path, methods in doc["paths"].items():
                for method, op in methods.items():
                    self.ops[(method.upper(), path)] = (service, op, comps)
        self.placed = set()

    def access(self, key) -> str:
        return self.ops[key][1].get("x-aalai-access", "public")

    def purpose(self, key) -> str:
        op = self.ops[key][1]
        return " ".join((op.get("description") or PURPOSE.get(key) or op.get("summary") or "").split())

    def undescribed(self) -> list[str]:
        """Operations with neither a description in their OpenAPI document nor one in ``PURPOSE``."""
        return [f"{m} {p}" for (m, p), (_, op, _) in self.ops.items() if not (op.get("description") or PURPOSE.get((m, p)))]

    def who(self, key) -> str:
        allowed = self.callers.get(key)
        return ", ".join(allowed) if allowed else "any platform service"

    def describe(self, key) -> str:
        if self.access(key) == "internal":
            access = f"Internal: {self.who(key)}"
        else:
            access = ACCESS_TEXT.get(self.access(key), self.access(key))
        note = NOTES.get(key)
        return "\n\n".join(part for part in (self.purpose(key), f"**Who may call:** {access}.", note) if part)

    def request(self, key, *, name=None, move=True, **overrides) -> dict:
        """The Postman request for an operation; ``move`` keeps it out of its service's main list."""
        service, op, comps = self.ops[key]
        method, path = key
        if move:
            self.placed.add(key)
        schema = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
        body = overrides.pop("body", BODIES.get(key, sample(schema, comps) if schema else None))
        if path.startswith("/internal/v1/subscriptions/"):
            if "user-profile" not in self.subs:  # never send a made-up list: it would replace the real one
                raise SystemExit("user-profile's subscription was not found in its main.py")
            body = {"event_types": self.subs["user-profile"]}
        if self.access(key) == "internal":
            caller = overrides.pop("caller", None) or (self.callers.get(key) or [DEFAULT_CALLER[service]])[0]
            return item(name or f"{method} {path}", "POST", "{{console}}/api/call", auth="none",
                        body={"target": service, "method": method, "path": URL_OVERRIDE.get(key, postman_path(path)),
                              "body": body, "as": caller},
                        pre=PRE.get(key, ()),
                        tests=js('const j = pm.response.json();  // the console wraps the answer: {status, body}',
                                 f'pm.test("{service} answered " + j.status, () => pm.expect(j.status).to.be.within(200, 299));',
                                 *SAVE_INTERNAL.get(key, ())),
                        description=self.describe(key) + f"\n\nSent through the dev console's proxy, which signs a "
                                    f"service token as \"{caller}\". The gateway refuses /internal paths.")
        headers = [("Idempotency-Key", "{{$guid}}")] if any(
            p.get("name") == "Idempotency-Key" for p in op.get("parameters", [])) else []
        given = overrides.pop("path", None)  # a flow's own path, with the variable it saved
        url = "{{gateway}}" + (given or URL_OVERRIDE.get(key, postman_path(path)))
        query = [p["name"] for p in op.get("parameters", []) if p.get("in") == "query"]
        if query and not given and key not in URL_OVERRIDE:
            url += "?" + "&".join(f"{q}=" for q in query)
        overrides.setdefault("auth", "none" if self.access(key) == "public" else "collection")
        overrides.setdefault("tests", SAVE.get(key, ()))
        overrides.setdefault("follow_redirects", key != ("GET", "/v1/oauth/authorize"))
        return item(name or f"{method} {path}", method, url, body=body, headers=headers,
                    description=self.describe(key), **overrides)


def build(cat: Catalog, version: str) -> dict:
    start = [
        cat.request(("POST", "/v1/auth/otp/send"), name="1. Send a sign-in code to your mobile",
                    body={"channel": "mobile", "destination": "{{mobile}}", "purpose": "signin"},
                    pre=MAKE_MOBILE, tests=SAVE_OTP),
        cat.request(("POST", "/v1/auth/dev/inbox"), name="2. Read the code from the dev inbox",
                    body={"destination": "{{mobile}}"}, tests=SAVE_CODE),
        cat.request(("POST", "/v1/auth/otp/verify"), name="3. Verify the code",
                    body={"otp_id": "{{otp_id}}", "code": "{{otp_code}}"}, tests=SAVE_SIGN_IN),
        cat.request(("POST", "/v1/users/register"), name="4. Register (new people only)",
                    body={"registration_token": "{{registration_token}}", "accept_terms": True},
                    pre=SKIP_IF_REGISTERED, tests=SAVE_REGISTERED),
        cat.request(("GET", "/v1/identity/me"), name="5. Who am I", move=False),
    ]
    add_email = [
        cat.request(("POST", "/v1/auth/otp/send"), name="1. Send a code to the email address",
                    body={"channel": "email", "destination": "{{email}}", "purpose": "add_identifier"},
                    pre=MAKE_EMAIL, tests=SAVE_OTP),
        cat.request(("POST", "/v1/auth/dev/inbox"), name="2. Read the code from the dev inbox",
                    body={"destination": "{{email}}"}, tests=SAVE_CODE),
        cat.request(("POST", "/v1/auth/identifiers"), name="3. Add the email address",
                    body={"otp_id": "{{otp_id}}", "code": "{{otp_code}}"}, tests=SAVE_IDENTIFIER),
    ]
    qr = [
        cat.request(("POST", "/v1/auth/qr/session"), name="1. The browser asks for a QR code",
                    body={"client_id": None}, tests=SAVE_QR),
        cat.request(("POST", "/v1/auth/qr/inspect"), name="2. Your phone reads it: who is asking",
                    body={"qr_payload": "{{qr_payload}}"}),
        cat.request(("POST", "/v1/auth/qr/approve"), name="3. Your phone approves",
                    body={"qr_payload": "{{qr_payload}}", "decision": "approve"}),
        cat.request(("POST", "/v1/auth/qr/poll"), name="4. The browser polls and is signed in",
                    body={"qr_session_id": "{{qr_session_id}}", "poll_secret": "{{poll_secret}}"},
                    tests=SAVE_BROWSER_TOKEN),
    ]
    oauth = [
        cat.request(("POST", "/v1/applications"), name="1. Register a public application", move=False,
                    body={"name": "Demo app (Postman)", "client_type": "public", "redirect_uris": ["{{redirect_uri}}"]},
                    tests=SAVE_OAUTH_CLIENT),
        cat.request(("POST", "/v1/oauth/authorize"), name="2. Allow it to sign you in (PKCE)",
                    body={"client_id": "{{oauth_client_id}}", "redirect_uri": "{{redirect_uri}}",
                          "response_type": "code", "scope": "openid", "state": "{{oauth_state}}",
                          "nonce": "{{$guid}}", "code_challenge": "{{code_challenge}}",
                          "code_challenge_method": "S256"},
                    pre=MAKE_PKCE, tests=SAVE_OAUTH_CODE),
        cat.request(("POST", "/v1/oauth/token"), name="3. The application exchanges the code", auth="none",
                    body=None, form={"grant_type": "authorization_code", "code": "{{oauth_code}}",
                                     "redirect_uri": "{{redirect_uri}}", "client_id": "{{oauth_client_id}}",
                                     "code_verifier": "{{code_verifier}}"},
                    tests=SAVE_APP_TOKEN),
        cat.request(("GET", "/v1/oauth/userinfo"), name="4. The application asks who you are",
                    auth="app_access_token"),
    ]
    delegates = [
        cat.request(("POST", "/v1/users/me/delegations"), name="1. Invite a family delegate", tests=SAVE_INVITE),
        cat.request(("POST", "/v1/auth/otp/send"), name="2. A second person signs in: send a code to their email",
                    move=False, body={"channel": "email", "destination": "{{delegate_email}}", "purpose": "signin"},
                    pre=MAKE_DELEGATE_EMAIL, tests=SAVE_DELEGATE_OTP),
        cat.request(("POST", "/v1/auth/dev/inbox"), name="3. Read their code from the dev inbox", move=False,
                    body={"destination": "{{delegate_email}}"}, tests=SAVE_DELEGATE_CODE),
        cat.request(("POST", "/v1/auth/otp/verify"), name="4. Verify their code", move=False,
                    body={"otp_id": "{{delegate_otp_id}}", "code": "{{delegate_otp_code}}"},
                    tests=SAVE_DELEGATE_SIGN_IN),
        cat.request(("POST", "/v1/users/register"), name="5. Register them", move=False,
                    body={"registration_token": "{{delegate_registration_token}}", "accept_terms": True},
                    tests=SAVE_DELEGATE_TOKEN),
        cat.request(("POST", "/v1/users/me/delegations:accept"), name="6. They accept your invite",
                    auth="delegate_access_token", tests=SAVE_DELEGATION),
        cat.request(("GET", "/v1/users/me/delegations"), name="7. You see your delegate", move=False),
        cat.request(("GET", "/v1/users/me/delegations"), name="8. They see you", move=False,
                    auth="delegate_access_token"),
        cat.request(("DELETE", "/v1/users/me/delegations/{id}"), name="9. End the delegation (you revoke it)",
                    path="/v1/users/me/delegations/{{delegation_link_id}}"),
        cat.request(("POST", "/v1/users/me/delegations"), name="10. Invite again", move=False, tests=SAVE_INVITE),
        cat.request(("DELETE", "/v1/users/me/delegations/{id}"), name="11. Cancel that invite", move=False,
                    path="/v1/users/me/delegations/{{invite_id}}"),
    ]
    remove = [cat.request(("GET", "/v1/auth/sessions"), move=False,
                          name="Pick another session and device to end (this one stays)")]
    remove += [cat.request(key) for key in RUN_LAST]
    flows = {"authentication": [("Add an email address", add_email), ("Sign in on another screen (QR)", qr),
                                ("Sign an application in (OAuth 2.0 + PKCE)", oauth)],
             "user-profile": [("Family delegates (two people)", delegates)]}
    folders = []
    for service, (_, title) in SERVICES.items():
        keys = [k for k in cat.ops if cat.ops[k][0] == service and k not in cat.placed]
        main = [cat.request(k, move=False) for k in keys if cat.access(k) != "internal"]
        internal = [cat.request(k, move=False, **({"caller": "user-profile"} if k[1].startswith(
            "/internal/v1/subscriptions/") else {})) for k in keys if cat.access(k) == "internal"]
        # Guided flows first, then each request on its own, then the internal routes.
        children = [{"name": n, "item": f} for n, f in flows.get(service, [])] + main
        if internal:
            children.append({"name": "Internal (through the dev console)", "item": internal})
        folders.append({"name": title, "item": children})
    health = [item("GET /readyz (gateway: which services are up)", "GET", "{{gateway}}/readyz", auth="none")]
    health += [item(f"GET /healthz ({s}, port {p})", "GET", f"http://127.0.0.1:{p}/healthz", auth="none")
               for s, (p, _) in SERVICES.items()]
    variables = {"gateway": GATEWAY, "console": CONSOLE, "redirect_uri": REDIRECT_URI, "subscriber": "user-profile",
                 "allow_subscription_change": "no"}
    for name in ("mobile", "email", "otp_id", "otp_code", "registration_token", "access_token", "refresh_token",
                 "session_id", "other_session_id", "other_device_id", "identity_id", "ulid", "vc", "card_payload",
                 "client_id", "agent_id", "link_id", "dependent_id", "identifier_id", "authenticator_id",
                 "credential_id", "qr_session_id", "poll_secret", "qr_payload", "browser_access_token",
                 "oauth_client_id", "code_verifier", "code_challenge", "oauth_state", "oauth_code",
                 "app_access_token", "mfa_token", "recovery_code", "new_identity_id", "internal_email", "internal_email_2",
                 "external_id", "invite_id", "invite_code", "delegate_email", "delegate_otp_id", "delegate_otp_code",
                 "delegate_registration_token", "delegate_access_token", "delegation_link_id"):
        variables.setdefault(name, "")
    return {
        "info": {
            "name": f"AALAI Platform API ({version})",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
            "description": (
                f"Every API the AALAI platform serves at {version}, built from the services' code. "
                "Dev stack only: the sign-in codes come from the dev inbox, which never runs in production.\n\n"
                "1. Run **Start here** (folder → Run). It signs a new person in with a random mobile number and "
                "keeps the access token for every other request. Run it again with `mobile` set to sign that "
                "person in again.\n"
                "2. Public and signed-in routes go through the gateway (`{{gateway}}`). Internal routes go "
                "through the dev console's proxy (`{{console}}`), which signs a service token for the calling "
                "service; its answer wraps the service's: `{status, body, elapsed_ms}`.\n"
                "3. Access tokens are short-lived: send **PF-02 Authentication → POST /v1/auth/token** to get "
                "a new pair.\n"
                "4. Requests that end sessions or remove things are in the last folder, **Remove and sign "
                "out**, so the whole collection can be run top to bottom."),
        },
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{access_token}}", "type": "string"}]},
        "variable": [{"key": k, "value": v} for k, v in variables.items()],
        "item": [{"name": "Start here: sign in (dev)", "item": start}, *folders,
                 {"name": "Operations (health)", "item": health},
                 {"name": "Remove and sign out (run last)", "item": remove}],
    }


def endpoint_list(cat: Catalog, version: str, collection_file: str) -> str:
    lines = [f"# AALAI Platform APIs at {version}", "",
             f"Generated from the services' code by `scripts/build_api_collection.py`. {len(cat.ops)} endpoints.",
             "",
             "- **Public and signed-in routes** are called through the gateway, `http://127.0.0.1:8100`, with "
             "`Authorization: Bearer <access token>` where the route needs a signed-in person.",
             "- **Internal routes** are refused by the gateway. Only platform services call them, with a "
             "service token; in development the dev console's proxy (`POST http://127.0.0.1:3199/api/call`, "
             "with `\"as\": \"<service>\"`) signs one.",
             f"- **Postman:** import `{collection_file}` and `AALAI-Platform-dev.postman_environment.json`, then "
             "run the \"Start here\" folder.", ""]
    for service, (port, title) in SERVICES.items():
        mine = [k for k in cat.ops if cat.ops[k][0] == service]
        lines += [f"## {title} (`{service}`, port {port}, {len(mine)} endpoints)", "",
                  "| Method | Path | Who may call | What it does |", "| --- | --- | --- | --- |"]
        for key in mine:
            access = cat.access(key)
            who = f"Internal: {cat.who(key)}" if access == "internal" else ACCESS_TEXT.get(access, access)
            lines.append(f"| {key[0]} | `{key[1]}` | {who} | {cat.purpose(key).replace('|', '/')} |")
        lines.append("")
    subs = "; ".join(f"{s}: {', '.join(types)}" for s, types in cat.subs.items())
    lines += ["## Event subscriptions", "", f"Registered by each service when it starts: {subs}.", "",
              "## Health", "", "Every service answers `GET /healthz` and `GET /readyz` on its own port. The "
              "gateway's `GET /readyz` lists every service as up or down.", ""]
    return "\n".join(lines)


def render() -> tuple[Catalog, dict[str, str]]:
    """The catalog, and each output file's text, as the code stands now."""
    version = (REPO / "VERSION").read_text().strip()
    cat = Catalog()
    environment = {"name": "AALAI dev stack", "values": [
        {"key": "gateway", "value": GATEWAY, "type": "default", "enabled": True},
        {"key": "console", "value": CONSOLE, "type": "default", "enabled": True}],
        "_postman_variable_scope": "environment"}
    return cat, {COLLECTION_FILE: json.dumps(build(cat, version), indent=2, ensure_ascii=False) + "\n",
                 ENVIRONMENT_FILE: json.dumps(environment, indent=2) + "\n",
                 "API.md": endpoint_list(cat, version, COLLECTION_FILE)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="write nothing; exit 1 if documentation/api/API.md no longer matches the code")
    parser.add_argument("--out", type=Path, default=OUT, help="output folder (default: documentation/api)")
    args = parser.parse_args()
    cat, files = render()
    undescribed = cat.undescribed()
    for name in undescribed:
        print(f"{name} has no description: give its route a docstring, or add one to PURPOSE", file=sys.stderr)
    if args.check:
        current = args.out / "API.md"
        if undescribed or not current.exists() or current.read_text() != files["API.md"]:
            sys.exit(f"{current} does not match the code: run scripts/build_api_collection.py")
        print(f"{current} matches the code")
        return
    args.out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (args.out / name).write_text(text)
    by_service = {s: sum(1 for k in cat.ops if cat.ops[k][0] == s) for s in SERVICES}
    print(f"{len(cat.ops)} endpoints (" + ", ".join(f"{s} {n}" for s, n in by_service.items()) + f") → {args.out}")


if __name__ == "__main__":
    main()
