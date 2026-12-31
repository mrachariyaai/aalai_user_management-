"""Identity service settings."""
from __future__ import annotations

from aalai_common.config import ServiceSettings


class IdentitySettings(ServiceSettings):
    # The host part of every did:web (a port is percent-encoded, per the did:web method).
    id_domain: str = "localhost%3A8100"
    # Where the platform is reached from outside; public URLs never come from request headers.
    public_base_url: str = "http://localhost:8100"
