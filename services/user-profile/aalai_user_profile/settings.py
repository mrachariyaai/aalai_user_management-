"""User-profile service settings."""
from __future__ import annotations

from aalai_common.config import ServiceSettings


class UserProfileSettings(ServiceSettings):
    max_dependents: int = 10  # active guardian links per person: each one mints an identity
