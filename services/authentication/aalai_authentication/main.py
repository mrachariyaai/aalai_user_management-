"""Authentication service app. Run with ``python -m aalai_authentication.main``."""
from __future__ import annotations

import time
from typing import Callable

from fastapi import FastAPI

from aalai_common.app import PLATFORM_AUDIENCE, create_service, serve
from aalai_common.kv import KV, RedisKV
from aalai_common.outbox import BackgroundLoop
from aalai_common.tokens import JwksCache, SessionRevocations, TokenVerifier

from . import SERVICE_NAME, __version__
from .api_sessions import router as sessions_router
from .identity_client import HttpIdentityClient, IdentityClient
from .keys import TokenKeys
from .sessions import SessionSweeper, device_revoked_handler, utc
from .settings import AuthSettings
from .tokens import TokenIssuer
from .wellknown import router as wellknown_router

SWEEP_INTERVAL_S = 60


def sweeper_loop(app: FastAPI) -> BackgroundLoop:
    return BackgroundLoop("session-sweeper", lambda: app.state.sweeper.run_once(utc(app.state.clock)),
                          SWEEP_INTERVAL_S)


def build_app(settings: AuthSettings, *, kv: KV | None = None, clock: Callable[[], float] = time.time,
              identity: IdentityClient | None = None) -> FastAPI:
    keys = TokenKeys.load_or_create(settings.keys_dir / "authentication" / "token-signing")
    # The session revocations every service checks, which only this service writes.
    shared_kv = kv or RedisKV(settings.redis_url, prefix="aalai:shared:")
    revocations = SessionRevocations(shared_kv)
    # This service checks its own tokens against its own keys, without fetching its JWKS over HTTP.
    verifier = TokenVerifier(settings.auth_issuer, PLATFORM_AUDIENCE, JwksCache(lambda: keys.jwks()), revocations)
    app = create_service(settings, title="AALAI Authentication", routers=[wellknown_router, sessions_router],
                         event_handlers={"device.revoked": device_revoked_handler(revocations)},
                         subscriptions=["device.revoked"], background=[sweeper_loop], verifier=verifier,
                         kv=kv, version=__version__)
    app.state.shared_kv = shared_kv
    app.state.clock = clock  # the time sessions and tokens are issued and checked at
    app.state.token_keys = keys
    app.state.revocations = revocations
    app.state.issuer = TokenIssuer(keys, settings.auth_issuer, settings.access_token_ttl_s, clock)
    app.state.identity = identity or HttpIdentityClient(app.state.signer, app.state.directory)
    app.state.sweeper = SessionSweeper(app.state.db, revocations, settings, SERVICE_NAME)
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app, AuthSettings)


if __name__ == "__main__":
    main()
