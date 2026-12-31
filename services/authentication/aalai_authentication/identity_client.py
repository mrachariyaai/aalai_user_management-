"""The identity service as authentication uses it: its internal API, over signed HTTP.

Identifiers sent here are personal data: they travel only in request bodies, never in paths.
"""
from __future__ import annotations

from typing import Annotated, Protocol

from pydantic import AfterValidator, BaseModel, Field

from aalai_common.config import ServiceDirectory
from aalai_common.errors import AalaiError, NotFound, ServiceUnavailable
from aalai_common.http import ServiceClient
from aalai_common.ids import is_valid_id
from aalai_common.service_auth import ServiceSigner


def _encodable(value: str) -> str:
    value.encode()  # a lone surrogate cannot be sent on
    return value


Text = Annotated[str, AfterValidator(_encodable)]


class DeviceInfo(BaseModel):
    """The ``"device"`` object of every sign-in request (limits as identity's)."""

    device_token: Text | None = Field(None, max_length=512)
    name: Text | None = Field(None, max_length=100)
    platform: Text | None = Field(None, max_length=50)
    user_agent: Text | None = Field(None, max_length=512)

    def with_user_agent(self, user_agent: str | None) -> "DeviceInfo":
        """The request's user agent, unless the device named its own."""
        return self if self.user_agent else self.model_copy(update={"user_agent": user_agent})


def identity_unavailable() -> ServiceUnavailable:
    return ServiceUnavailable("identity_unavailable", "Identities cannot be reached right now")


class IdentityClient(Protocol):
    """Answers are those of ``aalai_identity.internal_api``; a missing identity or client is ``None``
    where noted, and an identity outage is 503 ``identity_unavailable``."""

    def create_identity(self, kind: str, identifier: dict | None = None) -> dict: ...
    def lookup(self, type: str, value: str) -> dict | None: ...
    def add_identifier(self, identity_id: str, type: str, value: str) -> dict: ...
    def remove_identifier(self, identity_id: str, credential_id: str) -> dict: ...
    def touch_device(self, identity_id: str, device: DeviceInfo) -> dict: ...
    def get_identity(self, identity_id: str) -> dict | None: ...
    def get_client(self, client_id: str) -> dict | None: ...


class HttpIdentityClient(ServiceClient):
    def __init__(self, signer: ServiceSigner, directory: ServiceDirectory, **kwargs):
        super().__init__("identity", signer, directory, **kwargs)

    def _call(self, method: str, path: str, body: dict | None = None, *, missing_is_none: bool = False):
        try:
            return self.request(method, path, json=body)
        except AalaiError as e:
            if e.status >= 500:
                raise identity_unavailable() from None
            if missing_is_none and e.status == 404:
                return None
            raise

    def create_identity(self, kind: str, identifier: dict | None = None) -> dict:
        """``{"id", "did", "kind"}``. ``identifier`` (``{"type", "value"}``) must already be proven by OTP."""
        body: dict = {"kind": kind}
        if identifier is not None:
            body["identifier"] = {"type": identifier["type"], "value": identifier["value"]}
        return self._call("POST", "/internal/v1/identities", body)

    def lookup(self, type: str, value: str) -> dict | None:
        """``{"identity_id", "status"}`` of whoever holds the identifier."""
        return self._call("POST", "/internal/v1/identifiers:lookup", {"type": type, "value": value},
                          missing_is_none=True)

    def add_identifier(self, identity_id: str, type: str, value: str) -> dict:
        """``{"credential_id"}``; 409 ``identifier_taken`` if another identity holds it."""
        return self._call("POST", f"/internal/v1/identities/{_path_id(identity_id)}/identifiers",
                          {"type": type, "value": value})

    def remove_identifier(self, identity_id: str, credential_id: str) -> dict:
        """``{"type"}`` of the identifier removed; 404 if it is not the identity's, 409 ``last_identifier``
        for its last one."""
        if not is_valid_id(credential_id, "idc"):
            raise NotFound()  # names no identifier, and never reaches a path
        return self._call("DELETE", f"/internal/v1/identities/{_path_id(identity_id)}/identifiers/{credential_id}")

    def touch_device(self, identity_id: str, device: DeviceInfo) -> dict:
        """``{"device_id", "new": False}`` for a known device token, else ``{"device_id", "new": True,
        "device_token"}``."""
        return self._call("POST", f"/internal/v1/identities/{_path_id(identity_id)}/devices:touch",
                          device.model_dump(exclude_none=True))

    def get_identity(self, identity_id: str) -> dict | None:
        """``{"id", "kind", "did", "status"}``."""
        if not is_valid_id(identity_id):
            return None
        return self._call("GET", f"/internal/v1/identities/{identity_id}", missing_is_none=True)

    def get_client(self, client_id: str) -> dict | None:
        """An application or agent: ``{"client_id", "kind", "status", "name", "client_type",
        "redirect_uris", "jwks", "trust_level"}``."""
        if not is_valid_id(client_id):
            return None
        return self._call("GET", f"/internal/v1/clients/{client_id}", missing_is_none=True)


def _path_id(identity_id: str) -> str:
    """Only a well-formed AALAI ID goes into a path; anything else names no identity."""
    if not is_valid_id(identity_id):
        raise NotFound()
    return identity_id
