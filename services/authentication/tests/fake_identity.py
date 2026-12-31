"""An in-memory identity service with the answers of its internal API (``aalai_identity.internal_api``).

``test_fake_identity_mirrors_identity_internal_api`` runs the same calls against the real service.
"""
from __future__ import annotations

import secrets

from aalai_authentication.identity_client import DeviceInfo, identity_unavailable
from aalai_common.errors import Conflict, NotFound, ValidationFailed
from aalai_common.identifiers import normalize_identifier
from aalai_common.ids import is_valid_id, new_id, new_ulid

ID_PREFIXES = {"user": "usr", "business": "biz"}  # the kinds identity creates on request
CONTACT_TYPES = ("email", "mobile")  # the order identity lists an identity's "verified" types in


def _normalize(type: str, value: str) -> str:
    try:
        normalized = normalize_identifier(type, value)
        normalized.encode()
    except ValueError:
        raise ValidationFailed("invalid_identifier",
                               "A valid email address or mobile number is required") from None
    return normalized


class FakeIdentity:
    """``down = True`` answers every call as an unreachable identity service does."""

    def __init__(self, id_domain: str = "id.aalai.test"):
        self.id_domain = id_domain
        self.down = False
        self.identities: dict[str, dict] = {}
        self.credentials: dict[tuple[str, str], dict] = {}  # (type, normalized) -> id, identity_id
        self.devices: dict[str, dict] = {}  # device token -> device_id, identity_id
        self.clients: dict[str, dict] = {}

    def _available(self) -> None:
        if self.down:
            raise identity_unavailable()

    def _identity(self, identity_id: str) -> dict:
        if identity_id not in self.identities:
            raise NotFound()
        return self.identities[identity_id]

    def create_identity(self, kind: str, identifier: dict | None = None) -> dict:
        self._available()
        if kind not in ID_PREFIXES:
            raise ValidationFailed("invalid_kind", "Only user and business identities can be created here")
        normalized = _normalize(identifier["type"], identifier["value"]) if identifier else None
        if identifier and (identifier["type"], normalized) in self.credentials:
            raise Conflict("identifier_taken", "This identifier belongs to another identity")
        ulid = new_ulid()
        identity = {"id": f"{ID_PREFIXES[kind]}_{ulid}", "kind": kind,
                    "did": f"did:web:{self.id_domain}:id:{ulid}", "status": "active"}
        self.identities[identity["id"]] = identity
        if identifier:
            self.credentials[(identifier["type"], normalized)] = {"id": new_id("idc"),
                                                                  "identity_id": identity["id"]}
        return {k: identity[k] for k in ("id", "did", "kind")}

    def lookup(self, type: str, value: str) -> dict | None:
        self._available()
        held = self.credentials.get((type, _normalize(type, value)))
        if held is None:
            return None
        return {"identity_id": held["identity_id"], "status": self.identities[held["identity_id"]]["status"]}

    def add_identifier(self, identity_id: str, type: str, value: str) -> dict:
        self._available()
        normalized = _normalize(type, value)
        self._identity(identity_id)
        held = self.credentials.setdefault((type, normalized), {"id": new_id("idc"), "identity_id": identity_id})
        if held["identity_id"] != identity_id:
            raise Conflict("identifier_taken", "This identifier belongs to another identity")
        return {"credential_id": held["id"]}

    def remove_identifier(self, identity_id: str, credential_id: str) -> dict:
        self._available()
        if not is_valid_id(identity_id) or not is_valid_id(credential_id, "idc"):
            raise NotFound()
        self._identity(identity_id)
        held = [key for key, c in self.credentials.items() if c["identity_id"] == identity_id]
        removed = next((key for key in held if self.credentials[key]["id"] == credential_id), None)
        if removed is None:
            raise NotFound()
        if len(held) == 1:
            raise Conflict("last_identifier", "The last identifier cannot be removed")
        del self.credentials[removed]
        return {"type": removed[0]}

    def touch_device(self, identity_id: str, device: DeviceInfo) -> dict:
        self._available()
        self._identity(identity_id)
        known = self.devices.get(device.device_token) if device.device_token is not None else None
        if known is not None and known["identity_id"] == identity_id:
            return {"device_id": known["device_id"], "new": False}
        device_id, token = new_id("dev"), secrets.token_urlsafe(32)
        self.devices[token] = {"device_id": device_id, "identity_id": identity_id}
        return {"device_id": device_id, "new": True, "device_token": token}

    def get_identity(self, identity_id: str) -> dict | None:
        self._available()
        identity = self.identities.get(identity_id)
        if identity is None:
            return None
        held = {type for (type, _), c in self.credentials.items() if c["identity_id"] == identity_id}
        return {**identity, "verified": [t for t in CONTACT_TYPES if t in held]}

    def get_client(self, client_id: str) -> dict | None:
        self._available()
        client = self.clients.get(client_id) if is_valid_id(client_id) else None
        return dict(client) if client else None

    # Test set-up, not part of the identity API.

    def add_client(self, *, client_type: str = "public", redirect_uris: list[str] | None = None,
                   jwks: list[dict] | None = None, name: str = "Test application") -> dict:
        """A registered application, as ``GET /internal/v1/clients/{id}`` reports it."""
        client_id = new_id("app")
        self.identities[client_id] = {"id": client_id, "kind": "application",
                                      "did": f"did:web:{self.id_domain}:app:{client_id}", "status": "active"}
        self.clients[client_id] = {"client_id": client_id, "kind": "application", "status": "active",
                                   "name": name, "client_type": client_type,
                                   "redirect_uris": redirect_uris or ["https://app.example/callback"],
                                   "jwks": jwks or [], "trust_level": "unverified"}
        return dict(self.clients[client_id])

    def add_agent(self, *, jwk: dict, name: str = "Test agent") -> dict:
        """A registered agent, as ``GET /internal/v1/clients/{id}`` reports it: confidential, never
        redirected to, and signing with the public half of ``jwk``."""
        agent_id = new_id("agt")
        self.identities[agent_id] = {"id": agent_id, "kind": "agent", "did": f"did:key:z{new_ulid()}",
                                     "status": "active"}
        self.clients[agent_id] = {"client_id": agent_id, "kind": "agent", "status": "active", "name": name,
                                  "client_type": "confidential", "redirect_uris": [],
                                  "jwks": [{k: jwk[k] for k in ("kty", "crv", "x", "y")}],
                                  "trust_level": "unverified"}
        return dict(self.clients[agent_id])

    def set_status(self, identity_id: str, status: str) -> None:
        """An identity (and the client it is) suspended or reactivated."""
        self.identities[identity_id]["status"] = status
        if identity_id in self.clients:
            self.clients[identity_id]["status"] = status
