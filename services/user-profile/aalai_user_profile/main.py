"""User-profile service app. Run with ``python -m aalai_user_profile.main``."""
from __future__ import annotations

import time
from typing import Callable

from fastapi import FastAPI, Request
from starlette.datastructures import MutableHeaders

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


class NoStoreMiddleware:
    """``Cache-Control: no-store`` on every answer: each holds account data, a link or a code shown once, or says
    whether one exists, and no browser or proxy may keep it."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_no_store(message):
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])  # optional in ASGI
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_no_store)


def _answers_are_not_stored(app: FastAPI) -> None:
    app.add_middleware(NoStoreMiddleware)
    unhandled_error = app.exception_handlers[Exception]

    # A 500 is answered outside every middleware, so its handler sets the header too.
    async def unhandled(request: Request, exc: Exception):
        response = await unhandled_error(request, exc)
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_exception_handler(Exception, unhandled)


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
    _answers_are_not_stored(app)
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
