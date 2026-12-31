"""Authentication service app. Run with ``python -m aalai_authentication.main``."""
from __future__ import annotations

import time
from typing import Callable

from fastapi import FastAPI

from aalai_common.app import PLATFORM_AUDIENCE, create_service, serve
from aalai_common.keys import FieldCipher, LocalKeyManager
from aalai_common.kv import KV, RedisKV
from aalai_common.outbox import BackgroundLoop
from aalai_common.tokens import JwksCache, SessionRevocations, TokenVerifier

from . import SERVICE_NAME, __version__
from .api_mfa import router as mfa_router
from .api_oidc import oauth_error_handler
from .api_oidc import router as oidc_router
from .api_otp import dev_inbox_router
from .api_otp import router as otp_router
from .api_passkeys import router as passkeys_router
from .api_qr import router as qr_router
from .api_recovery import router as recovery_router
from .api_sessions import router as sessions_router
from .client_auth import ClientAuthenticator
from .identity_client import HttpIdentityClient, IdentityClient
from .keys import TokenKeys
from .mfa import MFA_DEVICE_KEY_LABEL, RECOVERY_CODE_KEY_LABEL, MfaChallenges, RecoveryCodes
from .oidc import AuthorizationCodes, OAuthError
from .otp import CODE_KEY_LABEL, DESTINATION_KEY_LABEL, INDEX_KEY_LABEL, OtpStore, RegistrationTokens
from .passkeys import Passkeys
from .qr import QrSessions
from .recovery import RecoveryLimits
from .senders import INBOX_KEY_LABEL, DevInboxSender, OtpSender
from .sessions import SessionSweeper, device_revoked_handler, utc
from .settings import AuthSettings
from .tokens import TokenIssuer
from .totp import TOTP_KEY_LABEL, Totp
from .wellknown import router as wellknown_router

SWEEP_INTERVAL_S = 60


def sweeper_loop(app: FastAPI) -> BackgroundLoop:
    return BackgroundLoop("session-sweeper", lambda: app.state.sweeper.run_once(utc(app.state.clock)),
                          SWEEP_INTERVAL_S)


def check_otp_sender(settings: AuthSettings, sender: OtpSender | None) -> None:
    """Codes need a way out, and the dev inbox, which shows them to anyone who asks, never runs in prod."""
    if sender is None and not settings.dev_inbox_enabled:
        raise RuntimeError("no OTP sender: one-time codes could not be delivered (the dev inbox is off, and the "
                           "notifications sender arrives with Plan 8)")
    if sender is None or isinstance(sender, DevInboxSender):
        if settings.env == "prod":
            raise RuntimeError("the dev inbox never runs in prod: it shows one-time codes to anyone who asks")
        if not settings.dev_inbox_enabled:
            raise RuntimeError("the dev inbox is off (AALAI_DEV_INBOX=false)")


def build_app(settings: AuthSettings, *, kv: KV | None = None, clock: Callable[[], float] = time.time,
              identity: IdentityClient | None = None, otp_sender: OtpSender | None = None) -> FastAPI:
    """``otp_sender`` defaults to the dev inbox, which is all there is before Plan 8."""
    check_otp_sender(settings, otp_sender)
    keys = TokenKeys.load_or_create(settings.keys_dir / "authentication" / "token-signing")
    # The session revocations every service checks, which only this service writes.
    shared_kv = kv or RedisKV(settings.redis_url, prefix="aalai:shared:")
    revocations = SessionRevocations(shared_kv)
    # This service checks its own tokens against its own keys, without fetching its JWKS over HTTP.
    verifier = TokenVerifier(settings.auth_issuer, PLATFORM_AUDIENCE, JwksCache(lambda: keys.jwks()), revocations)
    app = create_service(settings, title="AALAI Authentication",
                         routers=[wellknown_router, sessions_router, otp_router, passkeys_router, mfa_router,
                                  qr_router, recovery_router, oidc_router],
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
    app.state.qr = QrSessions(keys, revocations, ttl_s=settings.qr_ttl_s)  # in this service's database
    # OpenID Connect for applications: its refusals are in the RFC 6749 shape.
    app.add_exception_handler(OAuthError, oauth_error_handler)
    # One-time codes, passkey challenges, MFA tokens and authorization codes live in this service's own
    # KV; only revocations are shared.
    master = LocalKeyManager.load_or_create(settings.master_key_path)
    destinations, index_key = FieldCipher(master.derive(DESTINATION_KEY_LABEL)), master.derive(INDEX_KEY_LABEL)
    app.state.otp = OtpStore(app.state.kv, destinations, index_key, master.derive(CODE_KEY_LABEL), clock,
                             ttl_s=settings.otp_ttl_s, max_attempts=settings.otp_max_attempts)
    app.state.registration_tokens = RegistrationTokens(app.state.kv, destinations, clock)
    app.state.passkeys = Passkeys(app.state.kv, settings, clock)
    app.state.totp = Totp(FieldCipher(master.derive(TOTP_KEY_LABEL)))
    app.state.mfa = MfaChallenges(app.state.kv, FieldCipher(master.derive(MFA_DEVICE_KEY_LABEL)), clock)
    app.state.recovery_codes = RecoveryCodes(master.derive(RECOVERY_CODE_KEY_LABEL))
    app.state.recovery_limits = RecoveryLimits(app.state.kv, index_key, clock)
    app.state.oauth_codes = AuthorizationCodes(app.state.kv, clock)
    # A client assertion's audience is the issuer identifier, exactly.
    app.state.client_auth = ClientAuthenticator(app.state.kv, settings.auth_issuer, clock)
    app.state.otp_sender = otp_sender or DevInboxSender(
        app.state.kv, FieldCipher(master.derive(INBOX_KEY_LABEL)), index_key, clock)
    if isinstance(app.state.otp_sender, DevInboxSender):
        app.include_router(dev_inbox_router)
    return app


def main() -> None:
    serve(SERVICE_NAME, build_app, AuthSettings)


if __name__ == "__main__":
    main()
