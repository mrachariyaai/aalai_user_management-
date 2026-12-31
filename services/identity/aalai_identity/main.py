"""Identity service app. Run with ``python -m aalai_identity.main``."""
from __future__ import annotations

import time
from typing import Callable

from fastapi import FastAPI

from aalai_common.app import create_service, serve
from aalai_common.kv import KV
from aalai_common.tokens import TokenVerifier

from . import SERVICE_NAME, __version__
from .api import router
from .did import PlatformDid
from .identifiers import IdentifierVault
from .internal_api import router as internal_router
from .settings import IdentitySettings


def build_app(settings: IdentitySettings, *, kv: KV | None = None,
              verifier: TokenVerifier | None = None,
              clock: Callable[[], float] = time.time) -> FastAPI:
    app = create_service(settings, title="AALAI Identity", routers=[router, internal_router],
                         verifier=verifier, kv=kv, version=__version__)
    app.state.clock = clock  # the time credentials and cards are issued and checked at
    app.state.platform_did = PlatformDid(settings.keys_dir, settings.id_domain)
    app.state.identifiers = IdentifierVault(settings.master_key_path)
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app, IdentitySettings)


if __name__ == "__main__":
    main()
