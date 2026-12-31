"""User-profile service settings."""
from __future__ import annotations

from aalai_common.config import ServiceSettings


class UserProfileSettings(ServiceSettings):
    max_dependents: int = 10  # active guardian links per person: each one mints an identity
    delegation_invite_ttl_s: int = 259200  # 72 hours: an invite to be a family delegate works once within them
    max_delegates: int = 10  # active family delegates per person
    max_open_invites: int = 10  # a person's invites that are not yet used, cancelled or expired
