"""Service settings and the service directory (name -> base URL)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(os.environ.get("AALAI_REPO_ROOT") or Path(__file__).resolve().parents[4])


class ServiceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AALAI_", extra="ignore")

    service_name: str
    env: Literal["dev", "test", "prod"] = "dev"
    host: str = "127.0.0.1"
    port: int
    database_url: str | None = None
    redis_url: str = "redis://127.0.0.1:6379/0"
    keys_dir: Path = REPO_ROOT / "var" / "keys"
    services_file: Path = REPO_ROOT / "shared" / "security" / "services.json"
    auth_issuer: str = "http://127.0.0.1:8100"
    outbox_interval_s: float = 1.0

    @property
    def master_key_path(self) -> Path:
        return self.keys_dir / "master.key"

    @property
    def db_name(self) -> str:
        name = "aalaipf_" + self.service_name.replace("-", "_")
        return name + "_test" if self.env == "test" else name

    @property
    def effective_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"postgresql+psycopg:///{self.db_name}?host=/var/run/postgresql"


class ServiceDirectory:
    def __init__(self, mapping: dict[str, str]):
        self._m = {k: v.rstrip("/") for k, v in mapping.items()}

    @classmethod
    def load(cls, path: Path | str) -> "ServiceDirectory":
        return cls(json.loads(Path(path).read_text()))

    def url(self, name: str) -> str:
        return self._m[name]

    def names(self) -> list[str]:
        return list(self._m)
