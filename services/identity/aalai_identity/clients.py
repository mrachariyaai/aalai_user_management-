"""Applications and agents: identities that a person registers, and that sign in with their own keys.

Names, descriptions and redirect URIs never reach errors, logs, events or audit records.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import IntegrityError

from aalai_common.errors import Conflict, ValidationFailed

from .did import did_key_from_jwk, platform_did_for, public_p256_jwk, verify_key_proof
from .repo import create_identity, set_encryption_key

MAX_REDIRECT_URIS = 10
MAX_REDIRECT_URI_LENGTH = 2000
LOOPBACK_HOSTS = ("localhost", "127.0.0.1")  # the only hosts plain http may name
# Printable ASCII: no fragment, and no backslash (some browsers read it as "/").
URI_CHARACTERS = re.compile(r"[!-~]+")
# A host and optional port, so no userinfo, wildcard or percent-encoding.
AUTHORITY = re.compile(r"([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?")

_SELECT_APPLICATIONS = (
    "select a.id as client_id, i.did, a.name, a.client_type, a.redirect_uris, a.jwks,"
    " a.trust_level, i.status, a.created_at"
    " from applications a join identities i on i.id = a.id")


def _is_redirect_uri(uri: str) -> bool:
    if len(uri) > MAX_REDIRECT_URI_LENGTH or not URI_CHARACTERS.fullmatch(uri) or "#" in uri or "\\" in uri:
        return False
    try:
        parts = urlsplit(uri)
        parts.port  # raises if out of range
    except ValueError:
        return False
    if not AUTHORITY.fullmatch(parts.netloc):
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS)


def _check_redirect_uris(uris: list[str]) -> None:
    if not (0 < len(uris) <= MAX_REDIRECT_URIS and all(map(_is_redirect_uri, uris))):
        raise ValidationFailed(
            "invalid_redirect_uri",
            "Give 1 to 10 absolute https redirect URIs (http only for localhost), without fragments or"
            " user names")


def _create_identity(conn: Connection, kind: str, id_domain: str, did: str | None) -> tuple[str, str]:
    try:
        return create_identity(conn, kind, id_domain, did)
    except IntegrityError:  # the did:key is unique, so its key already names an identity
        raise Conflict("key_in_use", "This key already belongs to another identity") from None


def register_application(conn: Connection, owner_id: str, id_domain: str, *, name: str,
                         client_type: str, redirect_uris: list[str], jwk, key_proof,
                         now: float) -> tuple[str, str]:
    """Create the application's identity and record; returns ``(client_id, did)``.

    ``jwk`` is its ``private_key_jwt`` public key, which a confidential application must have; with it
    comes ``key_proof``, signed by that key.
    """
    _check_redirect_uris(redirect_uris)
    if jwk is not None:
        jwk = public_p256_jwk(jwk)
        verify_key_proof(key_proof, jwk, audience=platform_did_for(id_domain), subject=owner_id,
                         purpose="application", now=now)
    elif client_type == "confidential":
        raise ValidationFailed("jwk_required", "A confidential application needs a public key (jwk)")
    client_id, did = _create_identity(conn, "application", id_domain,
                                      did_key_from_jwk(jwk) if jwk else None)
    conn.execute(text(
        "insert into applications (id, owner_id, name, client_type, redirect_uris, jwks)"
        " values (:id, :owner_id, :name, :client_type, :redirect_uris, cast(:jwks as jsonb))"),
        {"id": client_id, "owner_id": owner_id, "name": name, "client_type": client_type,
         "redirect_uris": redirect_uris, "jwks": json.dumps([jwk]) if jwk else None})
    return client_id, did


def register_agent(conn: Connection, owner_id: str, id_domain: str, *, name: str, description: str,
                   signing_jwk, encryption_jwk, key_proof, now: float) -> tuple[str, str]:
    """Create the agent's identity and record; returns ``(agent_id, did)``."""
    signing_jwk, encryption_jwk = public_p256_jwk(signing_jwk), public_p256_jwk(encryption_jwk)
    verify_key_proof(key_proof, signing_jwk, audience=platform_did_for(id_domain), subject=owner_id,
                     purpose="agent", now=now)
    agent_id, did = _create_identity(conn, "agent", id_domain, did_key_from_jwk(signing_jwk))
    set_encryption_key(conn, agent_id, encryption_jwk)
    conn.execute(text(
        "insert into agents (id, owner_id, name, description, signing_jwk)"
        " values (:id, :owner_id, :name, :description, cast(:jwk as jsonb))"),
        {"id": agent_id, "owner_id": owner_id, "name": name, "description": description,
         "jwk": json.dumps(signing_jwk)})
    return agent_id, did


def _application(row: RowMapping) -> dict:
    return {**row, "jwks": row["jwks"] or []}


def owned_applications(conn: Connection, owner_id: str) -> list[dict]:
    rows = conn.execute(text(
        f"{_SELECT_APPLICATIONS} where a.owner_id = :owner_id order by a.created_at, a.id"),
        {"owner_id": owner_id}).mappings().all()
    return [_application(r) for r in rows]


def owned_application(conn: Connection, owner_id: str, client_id: str) -> dict | None:
    row = conn.execute(text(f"{_SELECT_APPLICATIONS} where a.id = :id and a.owner_id = :owner_id"),
                       {"id": client_id, "owner_id": owner_id}).mappings().first()
    return _application(row) if row else None


_SELECT_AGENTS = (
    "select g.id as agent_id, i.did, g.name, g.description, g.signing_jwk, i.status, g.created_at"
    " from agents g join identities i on i.id = g.id")


def _agent(row: RowMapping) -> dict:
    return {**row, "permissions": []}  # nothing grants an agent any yet


def owned_agents(conn: Connection, owner_id: str) -> list[dict]:
    rows = conn.execute(text(f"{_SELECT_AGENTS} where g.owner_id = :owner_id order by g.created_at, g.id"),
                        {"owner_id": owner_id}).mappings().all()
    return [_agent(r) for r in rows]


def owned_agent(conn: Connection, owner_id: str, agent_id: str) -> dict | None:
    row = conn.execute(text(f"{_SELECT_AGENTS} where g.id = :id and g.owner_id = :owner_id"),
                       {"id": agent_id, "owner_id": owner_id}).mappings().first()
    return _agent(row) if row else None


def find_client(conn: Connection, client_id: str) -> dict | None:
    """What the authentication service needs to sign an application or agent in."""
    row = conn.execute(text(
        "select i.kind, i.status, coalesce(a.name, g.name) as name, a.client_type, a.redirect_uris,"
        " a.jwks, a.trust_level, g.signing_jwk"
        " from identities i left join applications a on a.id = i.id left join agents g on g.id = i.id"
        " where i.id = :id and (a.id is not null or g.id is not null)"),
        {"id": client_id}).mappings().first()
    if row is None:
        return None
    client = {"client_id": client_id, "kind": row["kind"], "status": row["status"], "name": row["name"]}
    if row["kind"] == "agent":  # always signs with its own key, and is never redirected to
        return {**client, "client_type": "confidential", "redirect_uris": [],
                "jwks": [row["signing_jwk"]], "trust_level": "unverified"}
    return {**client, "client_type": row["client_type"], "redirect_uris": row["redirect_uris"],
            "jwks": row["jwks"] or [], "trust_level": row["trust_level"]}
