"""User-profile service app. Run with ``python -m aalai_user_profile.main``."""
from __future__ import annotations

import time
from typing import Callable

from fastapi import FastAPI

from aalai_common.app import create_service, serve
from aalai_common.kv import KV
from aalai_common.tokens import TokenVerifier

from . import SERVICE_NAME, __version__
from .accounts import AccountStore
from .api import router
from .api_delegations import router as delegations_router
from .api_dependents import router as dependents_router
from .guardians import GuardianVerifier, SelfDeclarationVerifier
from .handlers import user_registered_handler
from .identity_client import HttpIdentityClient, IdentityClient
from .internal_api import router as internal_router
from .settings import UserProfileSettings


def build_app(settings: UserProfileSettings, *, kv: KV | None = None,
              verifier: TokenVerifier | None = None, identity: IdentityClient | None = None,
              guardian_verifier: GuardianVerifier | None = None,
              clock: Callable[[], float] = time.time) -> FastAPI:
    """``guardian_verifier`` defaults to Phase 1's self-declaration, which refuses to verify anyone in prod."""
    accounts = AccountStore(settings.master_key_path)
    app = create_service(settings, title="AALAI User Profile",
                         routers=[router, dependents_router, delegations_router, internal_router],
                         event_handlers={"user.registered": user_registered_handler(accounts)},
                         subscriptions=["user.registered"], verifier=verifier, kv=kv, version=__version__)
    app.state.accounts = accounts
    app.state.clock = clock  # when guardians are verified, invites are made, used, cancelled or expire, and links end
    app.state.identity = identity or HttpIdentityClient(app.state.signer, app.state.directory)
    app.state.guardian_verifier = guardian_verifier or SelfDeclarationVerifier(app.state.identity, clock,
                                                                               settings.env)
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app, UserProfileSettings)


if __name__ == "__main__":
    main()
