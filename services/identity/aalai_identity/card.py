"""The Digital Identity Card: a short-lived signed payload for a QR code or an NFC tag.

It deliberately has no ``aud``, so it can never pass as an access token.
"""
from __future__ import annotations

from datetime import datetime

from aalai_common.ids import new_ulid

from .did import PlatformDid
from .vc import verified_payload

CARD_TYP = "aalai-card+jwt"
CARD_TTL_S = 300


def issue_card(did: PlatformDid, subject_did: str, aalai_id: str, verified: list[str],
               now: datetime) -> str:
    issued = int(now.timestamp())
    return did.sign({
        "iss": did.did,
        "sub": subject_did,
        "aalai_id": aalai_id,
        "verified": verified,
        "jti": f"urn:aalai:card:{new_ulid()}",
        "iat": issued,
        "exp": issued + CARD_TTL_S,
    }, CARD_TYP)


def verify_card(did: PlatformDid, token: str, now: datetime | None = None) -> dict:
    """The card's payload, or ``TokenRejected`` (a ``ValueError``)."""
    return verified_payload(did, token, CARD_TYP, now)
