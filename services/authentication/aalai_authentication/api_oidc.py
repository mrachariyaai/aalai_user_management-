"""AALAI as an OpenID Connect provider for applications, and client credentials for agents.

- ``GET /v1/oauth/authorize`` (public), where a standard client starts, sends the browser on to AALAI
  Access, at ``settings.access_app_url`` only, with the request's query as it came.
- ``POST /v1/oauth/authorize``: AALAI Access, once the person has said yes, asks with the person's
  own token (``logins.direct_user``: never an application's token, nor anyone acting for them). The
  client must be a known, active application and the redirect URI one it registered, exactly;
  ``scope`` must be "openid" (nothing else is known yet), PKCE S256 is required, and ``state``.
  The answer is where to send the browser back: the redirect URI with the code and the state.
- ``POST /v1/oauth/token`` (public, form-encoded): ``authorization_code`` starts the application's
  own session for the person (its ``client_id`` and scope kept on the row) and answers with an
  id_token beside the tokens; ``refresh_token`` rotates an application's session, for that
  application only (AALAI's own refresh, ``/v1/auth/token``, takes none of them); and
  ``client_credentials`` gives an agent or a confidential application a token of its own, on a
  session that cannot be refreshed and ends when the token does. Confidential clients authenticate
  with ``private_key_jwt`` at every grant (``client_auth``); public ones only ever by PKCE.
- ``GET /v1/oauth/userinfo``: the bearer's AALAI ID and DID, nothing else. With logout, it is the
  only route an application's token for a person reaches (``application_tokens=True``); every other
  SELF, TENANT and PLATFORM route refuses it (``aalai_common.access``).

Refusals of the two ``/v1/oauth`` endpoints an application uses are in the RFC 6749 shape
(``{"error", "error_description", "request_id"}``): 400, 401 ``invalid_client``, and 503
``temporarily_unavailable`` when a store or identity cannot be reached. A refused sign-in to AALAI
itself (no token, a revoked one, an application's) keeps the platform's shape, as on every route.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import text

from aalai_common.access import AccessClass, access
from aalai_common.context import RequestContext
from aalai_common.errors import AalaiError, NotFound, Unauthorized
from aalai_common.ids import is_valid_id
from aalai_common.tokens import Principal
from aalai_common.uow import unit_of_work

from .client_auth import asserted_client_id
from .logins import direct_user
from .oidc import (CHALLENGE, OAuthError, granted_scope, id_token, invalid_grant, invalid_request, pkce_matches,
                   rfc6749_errors)
from .responses import NO_STORE
from .sessions import RefreshTokenReused, refresh, revoke_session, start_session, utc
from .wellknown import AUTHORIZATION_PATH, TOKEN_PATH, USERINFO_PATH

router = APIRouter()

FORM_TYPE = "application/x-www-form-urlencoded"
MAX_FORM_BYTES = 16384
MAX_FORM_FIELDS = 20
MAX_QUERY_LENGTH = 4096
MAX_STATE_LENGTH = 512
URI_TEXT = re.compile(rb"[!-~]*")  # printable ASCII, no space: a query string as a browser sends it
VSCHAR = re.compile(r"[ -~]+")  # RFC 6749 Appendix A
CODE_REPLAYED = "code_replayed"


def _description(err: OAuthError) -> dict:
    return {"error": err.code, "error_description": err.message}


async def oauth_error_handler(request: Request, err: OAuthError) -> JSONResponse:
    ctx = getattr(request.state, "ctx", None)
    return JSONResponse({**_description(err), "request_id": getattr(ctx, "request_id", None) or "-"},
                        status_code=err.status, headers=NO_STORE)


def _tokens(body: dict) -> JSONResponse:
    return JSONResponse({**body, "token_type": "Bearer"}, headers=NO_STORE)


# Authorization


@router.get(AUTHORIZATION_PATH)
def authorize_redirect(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    """On to AALAI Access, which asks the signed-in person; the query is passed on as it came."""
    query = request.scope.get("query_string") or b""
    if len(query) > MAX_QUERY_LENGTH or not URI_TEXT.fullmatch(query) or b"#" in query:
        raise invalid_request("The authorization request cannot be read")
    location = request.app.state.settings.access_app_url.rstrip("/") + "/authorize"
    if query:
        location += "?" + query.decode("ascii")
    return Response(status_code=302, headers={"Location": location, **NO_STORE})


class AuthorizeBody(BaseModel):
    """Checked one by one in ``authorize``, so that every refusal is in the RFC 6749 shape."""

    client_id: object = None
    redirect_uri: object = None
    response_type: object = None
    scope: object = None
    state: object = None
    nonce: object = None
    code_challenge: object = None
    code_challenge_method: object = None


def _vschar(value: object, name: str, *, required: bool) -> str | None:
    if value is None or value == "":
        if required:
            raise invalid_request(f"{name} is required")
        return None
    if not isinstance(value, str) or len(value) > MAX_STATE_LENGTH or not VSCHAR.fullmatch(value):
        raise invalid_request(f"{name} must be 1 to {MAX_STATE_LENGTH} printable ASCII characters")
    return value


def _application(request: Request, client_id: object) -> dict:
    """A known, active application to sign in to; else 400 ``invalid_client`` (it is never redirected to)."""
    client = None
    if isinstance(client_id, str) and is_valid_id(client_id):
        client = request.app.state.identity.get_client(client_id)
    if client is None or client["kind"] != "application" or client["status"] != "active":
        raise OAuthError("invalid_client", "There is no such application to sign in to")
    return client


def _allowing_session(request: Request, principal: Principal, now: datetime) -> dict:
    """The person's session that allows the sign-in: its device, how and when it was signed in."""
    with request.app.state.db.transaction() as conn:
        row = conn.execute(text(
            "select device_id, amr, created_at from sessions where id = :id and identity_id = :identity_id"
            " and revoked_at is null and expires_at > :now"),
            {"id": principal.sid, "identity_id": principal.sub, "now": now}).mappings().first()
    if row is None:
        raise Unauthorized("session_revoked", "Session has been signed out")
    return dict(row)


@router.post(AUTHORIZATION_PATH)
def authorize(body: AuthorizeBody, request: Request, ctx: RequestContext = Depends(direct_user)):
    """The person allows ``client_id`` to sign them in: where to send their browser back, with a code."""
    state = request.app.state
    with rfc6749_errors():
        client = _application(request, body.client_id)
        if not isinstance(body.redirect_uri, str) or body.redirect_uri not in client["redirect_uris"]:
            raise invalid_request("redirect_uri is not one this application registered")
        if body.response_type != "code":
            raise OAuthError("unsupported_response_type", "Only response_type code is supported")
        scope = granted_scope(body.scope)
        if scope is None:
            raise OAuthError("invalid_scope", 'scope must be "openid"; no other scope is known')
        if body.code_challenge_method != "S256":
            raise invalid_request("PKCE is required, with code_challenge_method S256")
        if not isinstance(body.code_challenge, str) or not CHALLENGE.fullmatch(body.code_challenge):
            raise invalid_request("code_challenge must be the base64url SHA-256 of the code verifier")
        client_state = _vschar(body.state, "state", required=True)
        nonce = _vschar(body.nonce, "nonce", required=False)
        allowing = _allowing_session(request, ctx.principal, utc(state.clock))
        with unit_of_work(state.db, ctx) as uow:
            code = state.oauth_codes.issue(
                client_id=client["client_id"], redirect_uri=body.redirect_uri, code_challenge=body.code_challenge,
                scope=scope, nonce=nonce, identity_id=ctx.principal.sub, session_id=ctx.principal.sid,
                device_id=allowing["device_id"], amr=list(allowing["amr"]),
                auth_time=int(allowing["created_at"].timestamp()))
            uow.audit("auth.oauth.code_issued", resource_type="oauth_client", resource_id=client["client_id"])
    separator = "&" if "?" in body.redirect_uri else "?"
    return JSONResponse({"redirect_to": body.redirect_uri + separator + urlencode({"code": code,
                                                                                  "state": client_state})},
                        headers=NO_STORE)


# The token endpoint


async def _form(request: Request) -> dict[str, str]:
    """The request's form parameters; one given without a value counts as not given (RFC 6749 §3.1)."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != FORM_TYPE:
        raise invalid_request("Send the parameters form-encoded (application/x-www-form-urlencoded)")
    raw = await request.body()
    if len(raw) > MAX_FORM_BYTES:
        raise invalid_request("The request is too large")
    try:
        pairs = parse_qsl(raw.decode("utf-8"), keep_blank_values=True, max_num_fields=MAX_FORM_FIELDS,
                          errors="strict")
    except ValueError:  # not UTF-8, or too many fields
        raise invalid_request("The parameters cannot be read") from None
    params: dict[str, str] = {}
    for name, value in pairs:
        if name in params:
            raise invalid_request("A parameter is given more than once")
        params[name] = value
    return {name: value for name, value in params.items() if value}


@router.post(TOKEN_PATH)
async def token(request: Request, ctx: RequestContext = access(AccessClass.PUBLIC)):
    params = await _form(request)
    return await run_in_threadpool(_token, request, ctx, params)


def _token(request: Request, ctx: RequestContext, params: dict[str, str]) -> JSONResponse:
    with rfc6749_errors():
        grant_type = params.get("grant_type")
        if grant_type is None:
            raise invalid_request("grant_type is required")
        grant = GRANTS.get(grant_type)
        if grant is None:
            raise OAuthError("unsupported_grant_type", "This grant type is not supported")
        client = _client(request, params, grant_type)
        return grant(request, ctx, client, params)


def _client(request: Request, params: dict[str, str], grant_type: str) -> dict:
    """The client making the request, authenticated as its type requires and allowed this grant."""
    state = request.app.state
    client_id = params.get("client_id") or asserted_client_id(params.get("client_assertion"))
    client = state.identity.get_client(client_id) if client_id and is_valid_id(client_id) else None
    if client is None:
        raise OAuthError("invalid_client", "Unknown client", status=401)
    if client["status"] != "active":
        raise OAuthError("invalid_client", "This client cannot sign in", status=401)
    if grant_type == "client_credentials" and client["client_type"] != "confidential":
        raise OAuthError("unauthorized_client", "A public application cannot use client credentials")
    if grant_type != "client_credentials" and client["kind"] != "application":
        raise OAuthError("unauthorized_client", "Only an application signs people in")
    state.client_auth.authenticate(client, params)
    return client


def _authorization_code(request: Request, ctx: RequestContext, client: dict, params: dict[str, str]):
    state, client_id = request.app.state, client["client_id"]
    codes, code = state.oauth_codes, params.get("code")
    if code is None:
        raise invalid_request("code is required")
    digest, grant = codes.find(code)
    if codes.redeemed(digest) is not None:  # redeemed before: whoever holds it now, its session ends
        _replayed(request, ctx, client_id, digest)
    if (grant is None or grant.client_id != client_id or grant.redirect_uri != params.get("redirect_uri")
            or not pkce_matches(params.get("code_verifier"), grant.code_challenge)):
        raise invalid_grant()
    # Before the code is used up, so that an outage here leaves it to be tried again.
    now = utc(state.clock)
    person = state.identity.get_identity(grant.identity_id)
    if person is None or person["status"] != "active" or not _live(request, grant.session_id, now):
        raise invalid_grant("The person who allowed this has signed out, or cannot sign in")
    if not codes.claim(digest):  # a racing redemption claimed it first
        _replayed(request, ctx, client_id, digest)
    with unit_of_work(state.db, ctx) as uow:
        session_id, refresh_token = start_session(
            uow, identity_id=grant.identity_id, device_id=grant.device_id, amr=grant.amr, client_id=client_id,
            ip=ctx.ip, user_agent=ctx.user_agent, now=now, settings=state.settings, scope=grant.scope)
        ctx.principal = Principal(sub=grant.identity_id, kind="user", sid=session_id, client_id=client_id,
                                  amr=grant.amr, scopes=grant.scope.split())  # the audited actor
        uow.audit("auth.oauth.token_issued", resource_type="session", resource_id=session_id,
                  details={"client_id": client_id, "grant_type": "authorization_code"})
    codes.record_session(digest, session_id)
    if codes.replayed(digest):  # a racing redemption came after the claim, and found no session to revoke
        _replayed(request, ctx, client_id, digest, session_id=session_id)
    iat = int(state.clock())
    return _tokens({
        "access_token": state.issuer.access_token(sub=grant.identity_id, kind="user", sid=session_id,
                                                  scopes=grant.scope.split(), client_id=client_id, amr=grant.amr,
                                                  issued_at=iat),
        "id_token": id_token(state.token_keys, issuer=state.settings.auth_issuer, sub=grant.identity_id,
                             client_id=client_id, sid=session_id, amr=grant.amr, auth_time=grant.auth_time,
                             nonce=grant.nonce, did=person["did"], now=iat),
        "refresh_token": refresh_token, "expires_in": state.settings.access_token_ttl_s})


def _live(request: Request, session_id: str, now: datetime) -> bool:
    """Whether a session is still signed in: not revoked (in the shared store, 503 if it cannot be read,
    and in the database), and not ended."""
    state = request.app.state
    if state.revocations.is_revoked(session_id):
        return False
    with state.db.transaction() as conn:
        return conn.execute(text(
            "select 1 from sessions where id = :id and revoked_at is null and expires_at > :now"),
            {"id": session_id, "now": now}).first() is not None


def _replayed(request: Request, ctx: RequestContext, client_id: str, digest: str, *,
              session_id: str | None = None) -> None:
    """A code redeemed more than once: mark it so, end the session it started, and refuse (invalid_grant)."""
    state = request.app.state
    if session_id is None:
        state.oauth_codes.mark_replayed(digest)  # first, so that a winner still to record its session sees it
        session_id = state.oauth_codes.redeemed(digest)
    ctx.principal = None  # whoever presents a code is not known to be its person
    with unit_of_work(state.db, ctx) as uow:
        ended = is_valid_id(session_id or "", "ses") and revoke_session(uow, state.revocations, session_id,
                                                                         CODE_REPLAYED)
        if ended:
            uow.audit("auth.session.revoked", resource_type="session", resource_id=session_id,
                      details={"reason": CODE_REPLAYED})
            uow.emit("security.detected", {"kind": "authorization_code_replay", "severity": "high",
                                           "session_id": session_id})
        uow.audit("auth.oauth.code_replayed", resource_type="oauth_client", resource_id=client_id,
                  result="denied", reason=CODE_REPLAYED)
    raise invalid_grant("This authorization code was already used")


def _refresh_token(request: Request, ctx: RequestContext, client: dict, params: dict[str, str]):
    state = request.app.state
    refresh_token = params.get("refresh_token")
    if refresh_token is None:
        raise invalid_request("refresh_token is required")
    try:
        rotation = refresh(state.db, ctx, state.revocations, refresh_token, client_id=client["client_id"],
                           now=utc(state.clock), settings=state.settings)
    except RefreshTokenReused:
        raise invalid_grant("This refresh token was already used; the session is signed out") from None
    except AalaiError as e:
        if e.code == "refresh_token_already_rotated":
            raise invalid_grant("This refresh token was just used; use the one that replaced it") from None
        if e.code == "invalid_refresh_token":
            raise invalid_grant("The refresh token is not valid; sign in again") from None
        raise
    return _tokens({
        "access_token": state.issuer.access_token(sub=rotation.identity_id, kind=rotation.kind,
                                                  sid=rotation.session_id, scopes=(rotation.scope or "").split(),
                                                  client_id=rotation.client_id, amr=rotation.amr),
        "refresh_token": rotation.refresh_token, "expires_in": state.settings.access_token_ttl_s})


def _client_credentials(request: Request, ctx: RequestContext, client: dict, params: dict[str, str]):
    """A token for the client itself, on a session of its own that ends when the token does."""
    state, client_id, kind = request.app.state, client["client_id"], client["kind"]
    if "scope" in params:
        raise OAuthError("invalid_scope", "Client credentials carry no scope")
    iat, ttl = int(state.clock()), state.settings.access_token_ttl_s
    with unit_of_work(state.db, ctx) as uow:
        session_id, _ = start_session(
            uow, identity_id=client_id, device_id=None, amr=[], client_id=client_id, ip=ctx.ip,
            user_agent=ctx.user_agent, now=utc(state.clock), settings=state.settings,
            not_after=datetime.fromtimestamp(iat + ttl, timezone.utc), issue_refresh=False)
        ctx.principal = Principal(sub=client_id, kind=kind, sid=session_id, client_id=client_id)  # the actor
        uow.audit("auth.client_credentials.issued", resource_type="session", resource_id=session_id)
    return _tokens({"access_token": state.issuer.access_token(sub=client_id, kind=kind, sid=session_id,
                                                              client_id=client_id, issued_at=iat),
                    "expires_in": ttl})


GRANTS = {"authorization_code": _authorization_code, "refresh_token": _refresh_token,
          "client_credentials": _client_credentials}


# Userinfo


@router.get(USERINFO_PATH)
def userinfo(request: Request, ctx: RequestContext = access(AccessClass.SELF, application_tokens=True)):
    """The bearer's AALAI ID and DID: the one SELF route, with logout, that an application's token reaches."""
    identity = request.app.state.identity.get_identity(ctx.principal.sub)
    if identity is None:
        raise NotFound()
    return JSONResponse({"sub": ctx.principal.sub, "aalai_did": identity["did"]}, headers=NO_STORE)
