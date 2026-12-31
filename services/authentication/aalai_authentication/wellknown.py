"""The token signing keys (JWKS) and the OpenID Provider discovery document.

Every URL comes from ``settings.auth_issuer``, never from request headers, so a forged ``Host`` or
``X-Forwarded-*`` header cannot steer clients elsewhere.
"""
from __future__ import annotations

from fastapi import APIRouter, Request

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext

router = APIRouter()


def discovery_document(issuer: str) -> dict:
    base = issuer.rstrip("/")
    return {
        "issuer": issuer,
        "authorization_endpoint": base + "/v1/oauth/authorize",
        "token_endpoint": base + "/v1/oauth/token",
        "userinfo_endpoint": base + "/v1/oauth/userinfo",
        "jwks_uri": base + "/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "scopes_supported": ["openid"],
        "claims_supported": ["sub", "aalai_did"],
    }


@router.get("/.well-known/jwks.json")
def jwks(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    return request.app.state.token_keys.jwks()


@router.get("/.well-known/openid-configuration")
def openid_configuration(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    return discovery_document(request.app.state.settings.auth_issuer)
