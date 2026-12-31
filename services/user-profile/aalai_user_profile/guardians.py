"""Who may add a minor: a ``GuardianVerifier`` checks the would-be guardian (design §6). The evidence is personal data:
it is checked and dropped, and never stored, quoted in an error, put in an event or audit record, or logged. Only the
method and the time of the check are kept, on the link."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Protocol

from aalai_common.errors import Forbidden, ServiceUnavailable, ValidationFailed

from .identity_client import IdentityClient


@dataclass(frozen=True)
class GuardianVerification:
    method: str
    verified_at: datetime


class GuardianVerifier(Protocol):
    """Refuses with an AALAI error, or answers how and when ``holder_id`` was verified as a guardian. A DigiLocker
    verifier takes its own ``evidence`` through the same seam."""

    def verify(self, holder_id: str, evidence: dict) -> GuardianVerification: ...


def _not_verified(reason: str) -> Forbidden:
    return Forbidden("guardian_not_verified", "Only a verified guardian may add a dependent",
                     details={"reason": reason})


class SelfDeclarationVerifier:
    """Phase 1's default: the person declares they are an adult and the child's guardian, and identity has verified
    a mobile number of theirs. It is not enough for real children's data, so it answers 503 in prod."""

    METHOD = "self_declaration+verified_mobile"

    def __init__(self, identity: IdentityClient, clock: Callable[[], float], env: str):
        self.identity = identity
        self.clock = clock
        self.env = env

    def verify(self, holder_id: str, evidence: dict) -> GuardianVerification:
        if self.env == "prod":
            raise ServiceUnavailable("guardian_verification_unavailable",
                                     "Guardians cannot be verified here yet: a stronger check is needed first")
        if not _is_self_declaration(evidence):
            raise ValidationFailed("invalid_guardian_evidence",
                                   'The evidence must be {"method": "self_declaration", "adult": true,'
                                   ' "guardian": true}')
        identity = self.identity.get_identity(holder_id)
        if identity is None or identity["status"] != "active":
            raise _not_verified("identity_inactive")
        if "mobile" not in identity["verified"]:
            raise _not_verified("mobile_not_verified")
        return GuardianVerification(self.METHOD, datetime.fromtimestamp(self.clock(), timezone.utc))


def _is_self_declaration(evidence) -> bool:
    """Exactly the declaration: ``True`` itself, not 1 or ``"true"``, which compare or read as true."""
    return (isinstance(evidence, dict) and set(evidence) == {"method", "adult", "guardian"}
            and evidence["method"] == "self_declaration" and evidence["adult"] is True
            and evidence["guardian"] is True)
