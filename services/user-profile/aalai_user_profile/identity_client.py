"""The identity service as user-profile uses it, over signed HTTP: to mint a minor's AALAI ID, and to check a
guardian. Only AALAI IDs travel, and only a well-formed one goes into a path."""
from __future__ import annotations

from typing import Protocol

from aalai_common.config import ServiceDirectory
from aalai_common.errors import AalaiError, ServiceUnavailable
from aalai_common.http import ServiceClient
from aalai_common.ids import is_valid_id
from aalai_common.service_auth import ServiceSigner


def identity_unavailable() -> ServiceUnavailable:
    return ServiceUnavailable("identity_unavailable", "Identities cannot be reached right now")


class IdentityClient(Protocol):
    """Answers are those of ``aalai_identity.internal_api``. A missing identity is ``None``, and an identity outage
    is 503 ``identity_unavailable``."""

    def create_user_identity(self) -> dict: ...
    def get_identity(self, identity_id: str) -> dict | None: ...


class HttpIdentityClient(ServiceClient):
    def __init__(self, signer: ServiceSigner, directory: ServiceDirectory, **kwargs):
        super().__init__("identity", signer, directory, **kwargs)

    def _call(self, method: str, path: str, body: dict | None = None, *, missing_is_none: bool = False):
        try:
            return self.request(method, path, json=body)
        except AalaiError as e:
            if e.status >= 500:  # an error, a timeout or no answer at all
                raise identity_unavailable() from None
            if missing_is_none and e.status == 404:
                return None
            raise

    def create_user_identity(self) -> dict:
        """``{"id", "did", "kind"}`` of a new person with no identifier, so with no way to sign in."""
        return self._call("POST", "/internal/v1/identities", {"kind": "user"})

    def get_identity(self, identity_id: str) -> dict | None:
        """``{"id", "kind", "did", "status", "verified"}``. ``verified`` lists the types of the identity's
        identifiers (``"email"``, ``"mobile"``), never their values."""
        if not is_valid_id(identity_id):
            return None
        return self._call("GET", f"/internal/v1/identities/{identity_id}", missing_is_none=True)
