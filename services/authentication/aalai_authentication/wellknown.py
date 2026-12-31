"""The token signing keys (JWKS) and the OpenID Provider discovery document.

Every URL comes from ``settings.auth_issuer``, never from request headers, so a forged ``Host`` or
``X-Forwarded-*`` header cannot steer clients elsewhere.
"""
from __future__ import annotations

from fastapi import APIRouter, Request

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext

router = APIRouter()


AUTHORIZATION_PATH = "/v1/oauth/authorize"
TOKEN_PATH = "/v1/oauth/token"
USERINFO_PATH = "/v1/oauth/userinfo"
JWKS_PATH = "/.well-known/jwks.json"


def token_endpoint(issuer: str) -> str:
    """The token endpoint's URL. A client assertion's ``aud`` is the issuer instead (``client_auth``)."""
    return issuer.rstrip("/") + TOKEN_PATH


def discovery_document(issuer: str) -> dict:
    """What ``api_oidc`` implements; ``test_discovery_matches_implementation`` holds the two together."""
    base = issuer.rstrip("/")
    return {
        "issuer": issuer,
        "authorization_endpoint": base + AUTHORIZATION_PATH,
        "token_endpoint": token_endpoint(issuer),
        "userinfo_endpoint": base + USERINFO_PATH,
        "jwks_uri": base + JWKS_PATH,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],  # one AALAI ID for a person, whichever application asks
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid"],
        # The id_token's claims and userinfo's; none of them is a personal value.
        "claims_supported": ["iss", "sub", "aud", "azp", "exp", "iat", "auth_time", "nonce", "amr", "sid",
                             "aalai_did"],
    }


@router.get(JWKS_PATH)
def jwks(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    return request.app.state.token_keys.jwks()


@router.get("/.well-known/openid-configuration")
def openid_configuration(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    return discovery_document(request.app.state.settings.auth_issuer)
