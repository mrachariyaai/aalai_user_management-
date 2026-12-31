"""User-profile service app. Run with ``python -m aalai_user_profile.main``."""
from __future__ import annotations

from fastapi import FastAPI

from aalai_common.app import create_service, serve
from aalai_common.kv import KV
from aalai_common.tokens import TokenVerifier

from . import SERVICE_NAME, __version__
from .accounts import AccountStore
from .api import router
from .handlers import user_registered_handler
from .internal_api import router as internal_router
from .settings import UserProfileSettings


def build_app(settings: UserProfileSettings, *, kv: KV | None = None,
              verifier: TokenVerifier | None = None) -> FastAPI:
    accounts = AccountStore(settings.master_key_path)
    app = create_service(settings, title="AALAI User Profile", routers=[router, internal_router],
                         event_handlers={"user.registered": user_registered_handler(accounts)},
                         subscriptions=["user.registered"], verifier=verifier, kv=kv, version=__version__)
    app.state.accounts = accounts
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app, UserProfileSettings)


if __name__ == "__main__":
    main()
