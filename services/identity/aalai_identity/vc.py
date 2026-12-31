"""Verifiable credentials (VC-JWT) signed by the platform DID, and the time checks on signed tokens.

A credential says that a contact was verified, never what the contact is.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from aalai_common.ids import new_ulid

from .did import PlatformDid

VC_CONTEXT = "https://www.w3.org/2018/credentials/v1"
VC_TYP = "JWT"


class TokenRejected(ValueError):
    """A signed token that cannot be relied on; ``reason`` is what the caller may be told."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def iso_utc(moment: datetime | float) -> str:
    if not isinstance(moment, datetime):
        moment = datetime.fromtimestamp(moment, timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def verified_payload(did: PlatformDid, token: str, typ: str, now: datetime | None) -> dict:
    """The payload of a ``typ`` token the platform signed and that is in date at ``now``.

    No leeway: the platform checks its own times. A token is expired from ``exp`` on.
    """
    try:
        payload = did.verify(token, typ)
    except ValueError:
        raise TokenRejected("invalid") from None
    seconds = (now or datetime.now(timezone.utc)).timestamp()
    if seconds >= payload["exp"]:
        raise TokenRejected("expired")
    if seconds < payload.get("nbf", 0):
        raise TokenRejected("not_yet_valid")
    return payload


def issue_vc(did: PlatformDid, subject_did: str, vc_type: str, claims: dict,
             valid_days: int = 365, now: datetime | None = None) -> str:
    issued = now or datetime.now(timezone.utc)
    return did.sign({
        "iss": did.did,
        "sub": subject_did,
        "nbf": int(issued.timestamp()),
        "exp": int((issued + timedelta(days=valid_days)).timestamp()),
        "jti": f"urn:aalai:vc:{new_ulid()}",
        "vc": {"@context": [VC_CONTEXT], "type": ["VerifiableCredential", vc_type],
               "credentialSubject": {"id": subject_did, **claims}},
    }, VC_TYP)


def verify_vc(did: PlatformDid, token: str, now: datetime | None = None) -> dict:
    """The credential's payload, or ``TokenRejected`` (a ``ValueError``)."""
    return verified_payload(did, token, VC_TYP, now)
