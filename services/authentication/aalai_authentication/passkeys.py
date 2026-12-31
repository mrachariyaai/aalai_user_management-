"""Passkeys (WebAuthn): the registration and sign-in ceremonies, and the passkeys a person holds.

The ``webauthn`` library verifies every credential; this module keeps the challenges and the
``authenticators`` rows.

A challenge lasts 300 s in this service's KV and works once: the request that first sets its
consumed-marker (``setnx``) is the only one that may verify a credential against it, and the
challenge is deleted then, whether that verification succeeds or not. A person has one
registration challenge at a time (a new one replaces it). A sign-in challenge is named by the
``chl_`` id given out with it and names nobody: any discoverable passkey may answer it.

The RP ID and the origins a ceremony may come from are settings (``webauthn_rp_id``,
``passkey_origins``), never request headers. Every refusal answers alike, ``passkey_invalid``
(400 when registering, 401 when signing in). Only its reason, a code, reaches logs and records;
credential IDs, keys and user handles never do.

A signature counter must grow unless it stays at zero (WebAuthn §7.2). The passkey's row is
locked while an assertion is checked against it, so two racing assertions cannot both pass with
one count.

Without the KV no ceremony starts or ends: 503 ``passkey_store_unavailable``.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection
from webauthn import (generate_authentication_options, generate_registration_options,
                      verify_authentication_response, verify_registration_response)
from webauthn.helpers import (base64url_to_bytes, bytes_to_base64url, generate_challenge, options_to_json_dict,
                              parse_authentication_credential_json, parse_registration_credential_json)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AttestationConveyancePreference, AuthenticatorSelectionCriteria,
                                      AuthenticatorTransport, PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)

from aalai_common.errors import AalaiError
from aalai_common.ids import is_valid_id, new_id
from aalai_common.kv import KV
from aalai_common.uow import UoW

from .otp import FailClosedKV
from .settings import AuthSettings

CHALLENGE_TTL_S = 300
USER_NAME = "AALAI account"  # what an authenticator shows for the account: nothing personal
DEFAULT_NAME = "Passkey"
# The library's refusals as reason codes, by how its message starts: the message itself may quote
# what the client sent. Any other refusal is "invalid_credential".
LIBRARY_REASONS = (
    ("Unexpected client data origin", "origin_mismatch"),
    ("Unexpected RP ID hash", "rp_id_mismatch"),
    ("User verification is required", "user_not_verified"),
    ("Response sign count", "sign_count_regression"),
    ("Could not verify authentication signature", "bad_signature"),
    ("Client data challenge was not expected challenge", "challenge_mismatch"),
)


class PasskeyInvalid(AalaiError):
    """A refused passkey credential; all answer alike. ``reason``, a code, is for logs and records only."""

    def __init__(self, reason: str, *, status: int):
        super().__init__("passkey_invalid", "The passkey could not be verified", status=status)
        self.reason = reason


class PasskeyKV(FailClosedKV):
    """The KV that passkey challenges live in. Not reaching it is 503: no ceremony starts or ends."""

    store = "passkey store"
    code, message = "passkey_store_unavailable", "Passkeys cannot be handled right now"


def _library_reason(refused: Exception) -> str:
    message = str(refused)
    return next((code for start, code in LIBRARY_REASONS if message.startswith(start)), "invalid_credential")


class Passkeys:
    def __init__(self, kv: KV, settings: AuthSettings, clock: Callable[[], float], *,
                 ttl_s: int = CHALLENGE_TTL_S):
        self.kv = PasskeyKV(kv)
        self.rp_id = settings.webauthn_rp_id
        self.rp_name = settings.webauthn_rp_name
        self.origins = settings.passkey_origins
        self.clock = clock
        self.ttl_s = ttl_s

    def _issue(self, key: str, challenge_id: str) -> bytes:
        challenge = generate_challenge()
        record = {"challenge_id": challenge_id, "challenge": bytes_to_base64url(challenge),
                  "expires_at": self.clock() + self.ttl_s}
        self.kv.set(key, json.dumps(record), self.ttl_s)
        return challenge

    def _use(self, key: str, *, status: int, challenge_id: str | None = None) -> bytes:
        """The challenge kept under ``key``, used up whatever happens next: ``PasskeyInvalid`` if none is left."""
        raw = self.kv.get(key)
        if raw is None:  # never given out, expired, or used: its marker outlives it
            used = challenge_id is not None and self.kv.get(f"passkey:used:{challenge_id}") is not None
            raise PasskeyInvalid("challenge_reused" if used else "unknown_challenge", status=status)
        record = json.loads(raw)
        if not self.kv.setnx(f"passkey:used:{record['challenge_id']}", "1", self.ttl_s):
            raise PasskeyInvalid("challenge_reused", status=status)  # a racing request used it first
        self.kv.delete(key)
        if self.clock() >= record["expires_at"]:
            raise PasskeyInvalid("challenge_expired", status=status)
        return base64url_to_bytes(record["challenge"])

    # Registering a passkey: the person is signed in.

    def registration_options(self, conn: Connection, identity_id: str) -> dict:
        """Creation options for a new passkey of ``identity_id``, which none of theirs may answer."""
        held = conn.execute(text(
            "select credential_id, transports from authenticators where identity_id = :identity_id"
            " and type = 'passkey' and revoked_at is null order by created_at, id"),
            {"identity_id": identity_id}).all()
        challenge = self._issue(f"passkey:register:{identity_id}", new_id("chl"))
        options = generate_registration_options(
            rp_id=self.rp_id, rp_name=self.rp_name, user_id=identity_id.encode(), user_name=USER_NAME,
            user_display_name=USER_NAME, challenge=challenge, timeout=self.ttl_s * 1000,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(
                id=row.credential_id, transports=[AuthenticatorTransport(t) for t in row.transports or []])
                for row in held])
        return options_to_json_dict(options)

    def register(self, uow: UoW, identity_id: str, credential: dict, *, name: str, now: datetime,
                 session_id: str | None = None) -> str:
        """Keep the passkey ``credential`` proves, made for this person's challenge: its ``atr_`` id.

        ``session_id``: the session adding it, if it is the person's first second factor.
        """
        challenge = self._use(f"passkey:register:{identity_id}", status=400)
        try:
            parsed = parse_registration_credential_json(credential)
            verified = verify_registration_response(
                credential=parsed, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origins, require_user_verification=True)
        except (WebAuthnException, ValueError) as refused:
            raise PasskeyInvalid(_library_reason(refused), status=400) from None
        authenticator_id = new_id("atr")
        inserted = uow.conn.execute(text(
            "insert into authenticators (id, identity_id, type, name, credential_id, public_key, sign_count,"
            " transports, created_at, confirmed_at, session_id)"
            " values (:id, :identity_id, 'passkey', :name, :credential_id, :public_key, :sign_count, :transports,"
            " :now, :now, :session_id) on conflict (credential_id) do nothing"),
            {"id": authenticator_id, "identity_id": identity_id, "name": name, "session_id": session_id,
             "credential_id": verified.credential_id, "public_key": verified.credential_public_key,
             "sign_count": verified.sign_count, "now": now,
             "transports": [t.value for t in parsed.response.transports or []]})
        if inserted.rowcount != 1:  # WebAuthn §7.1: a credential ID registered before is refused
            raise PasskeyInvalid("credential_taken", status=400)
        return authenticator_id

    # Signing in with a passkey: nobody is named first.

    def login_options(self) -> tuple[str, dict]:
        """``(challenge_id, request options)``: no credentials are listed, so the options name nobody."""
        challenge_id = new_id("chl")
        challenge = self._issue(f"passkey:login:{challenge_id}", challenge_id)
        options = generate_authentication_options(
            rp_id=self.rp_id, challenge=challenge, timeout=self.ttl_s * 1000, allow_credentials=[],
            user_verification=UserVerificationRequirement.REQUIRED)
        return challenge_id, options_to_json_dict(options)

    def authenticate(self, uow: UoW, challenge_id: str, credential: dict, *, now: datetime) -> str:
        """The identity whose passkey made this assertion for the challenge; its counter moves on.

        401 ``PasskeyInvalid`` for an unknown, used or expired challenge, an unknown or removed
        passkey, a user handle of someone else, and any assertion the library refuses.
        """
        if not is_valid_id(challenge_id, "chl"):
            raise PasskeyInvalid("unknown_challenge", status=401)
        challenge = self._use(f"passkey:login:{challenge_id}", status=401, challenge_id=challenge_id)
        try:
            parsed = parse_authentication_credential_json(credential)
        except (WebAuthnException, ValueError):
            raise PasskeyInvalid("malformed", status=401) from None
        held = uow.conn.execute(text(
            "select id, identity_id, public_key, sign_count from authenticators where credential_id = :credential_id"
            " and type = 'passkey' and revoked_at is null for update"),
            {"credential_id": parsed.raw_id}).first()
        if held is None:
            raise PasskeyInvalid("unknown_credential", status=401)
        user_handle = parsed.response.user_handle
        if user_handle is not None and user_handle != held.identity_id.encode():
            raise PasskeyInvalid("user_handle_mismatch", status=401)
        try:
            verified = verify_authentication_response(
                credential=parsed, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origins, credential_public_key=held.public_key,
                credential_current_sign_count=held.sign_count, require_user_verification=True)
        except (WebAuthnException, ValueError) as refused:
            raise PasskeyInvalid(_library_reason(refused), status=401) from None
        uow.conn.execute(text("update authenticators set sign_count = :sign_count, last_used_at = :now where id = :id"),
                         {"sign_count": verified.new_sign_count, "now": now, "id": held.id})
        return held.identity_id


def held_passkeys(conn: Connection, identity_id: str) -> list[dict]:
    """The person's passkeys that can be used, oldest first."""
    rows = conn.execute(text(
        "select id, name, transports, created_at, last_used_at from authenticators where identity_id = :identity_id"
        " and type = 'passkey' and revoked_at is null order by created_at, id"),
        {"identity_id": identity_id}).mappings().all()
    return [{**row, "transports": list(row["transports"] or [])} for row in rows]


def revoke_passkey(uow: UoW, identity_id: str, authenticator_id: str, *, now: datetime) -> bool:
    """Remove one of the person's passkeys. ``False`` if it is unknown, removed, or someone else's."""
    if not is_valid_id(authenticator_id, "atr"):
        return False
    return uow.conn.execute(text(
        "update authenticators set revoked_at = :now where id = :id and identity_id = :identity_id"
        " and type = 'passkey' and revoked_at is null"),
        {"now": now, "id": authenticator_id, "identity_id": identity_id}).rowcount == 1
