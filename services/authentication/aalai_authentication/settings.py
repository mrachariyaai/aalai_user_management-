"""Authentication service settings."""
from __future__ import annotations

from aalai_common.config import ServiceSettings

# The portal origins the gateway admits (its CORS origins): where passkey ceremonies come from.
PORTAL_ORIGINS = [f"http://{host}:{port}" for host in ("localhost", "127.0.0.1") for port in range(3100, 3104)]
# The dev console (tools/dev-console), opened by the RP ID's name: in dev it may hold passkeys too.
DEV_CONSOLE_ORIGIN = "http://localhost:3199"


class AuthSettings(ServiceSettings):
    access_token_ttl_s: int = 600
    refresh_idle_ttl_s: int = 2592000  # a session unused for 30 days ends
    session_max_age_s: int = 7776000  # and every session ends after 90 days
    refresh_reuse_grace_s: int = 5  # a rotated refresh token presented again within this is a race, not theft
    otp_ttl_s: int = 300
    otp_max_attempts: int = 5
    qr_ttl_s: int = 120
    # Without a second factor yet, adding one needs a session started within this: someone holding
    # an old session (a stolen token, a device left signed in) cannot add a factor of their own.
    factor_setup_max_age_s: int = 600
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "AALAI"
    webauthn_origins: list[str] = PORTAL_ORIGINS
    # Where AALAI Access, the sign-in app, is reached; public URLs never come from request headers.
    access_app_url: str = "http://localhost:3100"
    cookie_secure: bool | None = None  # None: Secure cookies in prod only
    dev_inbox: bool | None = None  # None: the dev inbox everywhere but prod

    @property
    def secure_cookies(self) -> bool:
        return self.env == "prod" if self.cookie_secure is None else self.cookie_secure

    @property
    def dev_inbox_enabled(self) -> bool:
        return self.env != "prod" if self.dev_inbox is None else self.dev_inbox

    @property
    def passkey_origins(self) -> list[str]:
        """Where a passkey ceremony may come from: ``webauthn_origins``, and in dev the dev console too."""
        if self.env == "dev" and DEV_CONSOLE_ORIGIN not in self.webauthn_origins:
            return [*self.webauthn_origins, DEV_CONSOLE_ORIGIN]
        return list(self.webauthn_origins)
