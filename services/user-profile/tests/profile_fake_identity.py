"""identity's internal API as user-profile calls it (``aalai_user_profile.identity_client``), in memory.

``test_fake_identity_mirrors_identity_internal_api`` runs the same calls against the real service. The module is
not called ``fake_identity``: authentication's tests put one of that name on ``sys.path`` (P27).
"""
from __future__ import annotations

from typing import Callable

from aalai_common.ids import is_valid_id, new_ulid
from aalai_user_profile.identity_client import identity_unavailable

CONTACT_TYPES = ("email", "mobile")  # the order identity lists "verified" in


class ProfileFakeIdentity:
    """``down = True`` answers every call as an unreachable identity service does. ``on_create`` runs with the new
    AALAI ID before ``create_user_identity`` returns; ``created`` lists the IDs minted, and ``calls`` every call."""

    def __init__(self, id_domain: str = "id.aalai.test"):
        self.id_domain = id_domain
        self.down = False
        self.on_create: Callable[[str], None] | None = None
        self.created: list[str] = []
        self.calls: list[str] = []
        self.identities: dict[str, dict] = {}

    def _called(self, name: str) -> None:
        self.calls.append(name)
        if self.down:
            raise identity_unavailable()

    def _new_person(self, verified: tuple[str, ...], status: str) -> dict:
        ulid = new_ulid()
        identity = {"id": f"usr_{ulid}", "kind": "user", "did": f"did:web:{self.id_domain}:id:{ulid}",
                    "status": status, "verified": [t for t in CONTACT_TYPES if t in verified]}
        self.identities[identity["id"]] = identity
        return identity

    def create_user_identity(self) -> dict:
        self._called("create_user_identity")
        identity = self._new_person((), "active")  # no identifier: a person with no way to sign in
        self.created.append(identity["id"])
        if self.on_create is not None:
            self.on_create(identity["id"])
        return {k: identity[k] for k in ("id", "did", "kind")}

    def get_identity(self, identity_id: str) -> dict | None:
        self._called("get_identity")
        identity = self.identities.get(identity_id) if is_valid_id(identity_id) else None
        return {**identity, "verified": list(identity["verified"])} if identity else None

    # Test set-up, not part of the identity API.

    def add_person(self, verified: tuple[str, ...] = ("mobile",), status: str = "active") -> str:
        """A registered person holding identifiers of the ``verified`` types; their AALAI ID."""
        return self._new_person(tuple(verified), status)["id"]
