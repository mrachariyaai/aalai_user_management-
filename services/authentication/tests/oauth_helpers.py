"""Test helpers for the OAuth and OpenID Connect tests: PKCE pairs, client keys and assertions, and the
authorization code flow as an application runs it."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from sqlalchemy import text

from aalai_common.ids import new_ulid
from aalai_common.tokens import SessionRevocations

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
REDIRECT = "https://app.example/callback"  # the fake identity's default redirect URI
RFC6749_FIELDS = {"error", "error_description", "request_id"}
ID_TOKEN_CLAIMS = {"iss", "sub", "aud", "azp", "exp", "iat", "auth_time", "nonce", "amr", "sid", "aalai_did"}
CODE_RESPONSE = {"access_token", "id_token", "refresh_token", "token_type", "expires_in"}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def pkce() -> tuple[str, str]:
    """A code verifier and its S256 challenge (RFC 7636)."""
    verifier = b64(secrets.token_bytes(32))
    return verifier, b64(hashlib.sha256(verifier.encode()).digest())


def keypair() -> tuple[ec.EllipticCurvePrivateKey, dict]:
    """A P-256 key and its public JWK, as a client registers it."""
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(key.public_key()))
    return key, {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def rows(env, sql: str, **params) -> list[dict]:
    with env["db"].transaction() as c:
        return [dict(r) for r in c.execute(text(sql), params).mappings().all()]


def events(env, type: str) -> list[dict]:
    return [r["data"] for r in rows(env, "select data from event_outbox where type = :t order by seq", t=type)]


def audits(env, action: str) -> list[dict]:
    return [a for a in events(env, "audit.recorded") if a["action"] == action]


def session(env, session_id: str) -> dict:
    [row] = rows(env, "select * from sessions where id = :id", id=session_id)
    return row


def revoked(env, session_id: str) -> bool:
    return SessionRevocations(env["kv"]).is_revoked(session_id)


def oauth_error(resp) -> tuple[int, str]:
    """The status and RFC 6749 ``error`` of a refusal, after checking it has that shape."""
    body = resp.json()
    assert set(body) == RFC6749_FIELDS, resp.text
    return resp.status_code, body["error"]


def platform_error(resp) -> tuple[int, str]:
    return resp.status_code, resp.json()["error"]["code"]


def authorize(env, person: dict, app: dict, *, challenge: str, **over):
    """POST /v1/oauth/authorize as AALAI Access calls it, with the person's own token. ``None`` drops a field."""
    body = {"client_id": app["client_id"], "redirect_uri": (app["redirect_uris"] or [None])[0],
            "response_type": "code", "scope": "openid", "state": "state-1", "nonce": "nonce-1",
            "code_challenge": challenge, "code_challenge_method": "S256", **over}
    return env["client"].post("/v1/oauth/authorize", json={k: v for k, v in body.items() if v is not None},
                              headers=person["auth"])


def issued_code(resp) -> str:
    assert resp.status_code == 200, resp.text
    [code] = parse_qs(urlsplit(resp.json()["redirect_to"]).query)["code"]
    return code


def token(env, *, client=None, **params):
    """POST /v1/oauth/token, form-encoded."""
    return (client or env["client"]).post("/v1/oauth/token", data=params)


def exchange(env, app: dict, code: str, verifier: str, *, client=None, **over):
    """The application's redemption of a code."""
    params = {"grant_type": "authorization_code", "code": code, "redirect_uri": app["redirect_uris"][0],
              "client_id": app["client_id"], "code_verifier": verifier, **over}
    return token(env, client=client, **{k: v for k, v in params.items() if v is not None})


def token_endpoint(env) -> str:
    """The token endpoint's URL: not a client assertion's audience (the issuer identifier is)."""
    return env["settings"].auth_issuer + "/v1/oauth/token"


def assertion(env, key, client_id: str, *, exp_in: int = 60, alg: str = "ES256", headers: dict | None = None,
              **over) -> str:
    """A private_key_jwt client assertion; ``None`` in ``over`` drops a claim."""
    now = int(env["clock"]())
    payload = {"iss": client_id, "sub": client_id, "aud": env["settings"].auth_issuer, "exp": now + exp_in,
               "iat": now, "jti": new_ulid(), **over}
    return jwt.encode({k: v for k, v in payload.items() if v is not None}, key, algorithm=alg, headers=headers)


def client_auth(signed: str) -> dict:
    return {"client_assertion_type": ASSERTION_TYPE, "client_assertion": signed}


def signed_in_to(env, person: dict, app: dict, *, key=None, **authorize_over) -> dict:
    """The authorization code flow, start to end: the token response, with the code and verifier."""
    verifier, challenge = pkce()
    code = issued_code(authorize(env, person, app, challenge=challenge, **authorize_over))
    extra = client_auth(assertion(env, key, app["client_id"])) if key is not None else {}
    resp = exchange(env, app, code, verifier, **extra)
    assert resp.status_code == 200, resp.text
    return {**resp.json(), "code": code, "verifier": verifier}
