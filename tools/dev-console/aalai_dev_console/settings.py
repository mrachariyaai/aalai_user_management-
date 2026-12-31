"""Dev console settings (``AALAI_*`` env vars, as for the services)."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

from aalai_common.config import REPO_ROOT


class DevConsoleSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AALAI_", extra="ignore")

    env: Literal["dev", "test", "prod"] = "dev"
    host: str = "127.0.0.1"
    port: int = 3199
    keys_dir: Path = REPO_ROOT / "var" / "keys"
    services_file: Path = REPO_ROOT / "shared" / "security" / "services.json"
    gateway_url: str = "http://127.0.0.1:8100"
    features_file: Path = REPO_ROOT / "FEATURES.md"
