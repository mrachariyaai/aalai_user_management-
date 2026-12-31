"""Verifiable credentials and the Digital Identity Card."""
import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from sqlalchemy import text

from aalai_common.errors import Unauthorized
from aalai_common.ids import is_valid_id
from aalai_common.kv import MemoryKV
from aalai_common.tokens import JwksCache, SessionRevocations, TokenVerifier
from aalai_identity.did import PlatformDid
from aalai_identity.vc import issue_vc, verify_vc

PLATFORM_DID = "did:web:id.aalai.test"
EMAIL = "asha.kumar@example.com"
MOBILE = "+919876543210"
INVALID_VC = {"valid": False, "type": None, "subject": None, "issuer": None, "expires_at": None}


def _person(env, *identifiers) -> dict:
    person = env["create"]()
    for type, value in identifiers:
        resp = env["client"].post(f"/internal/v1/identities/{person['id']}/identifiers",
                                  json={"type": type, "value": value},
                                  headers=env["service_auth"]("authentication"))
        assert resp.status_code == 201, resp.text
    return person


def _get(env, identity_id: str, path: str) -> dict:
    resp = env["client"].get(f"/v1/identity/me/{path}", headers=env["user_auth"](identity_id))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _check_vc(env, credential: str) -> dict:
    resp = env["client"].post("/v1/identity/credentials:verify", json={"credential": credential})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _check_card(env, payload: str) -> dict:
    resp = env["client"].post("/v1/identity/card:verify", json={"payload": payload})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def _set_status(env, identity_id: str, status: str) -> None:
    with env["db"].transaction() as c:
        c.execute(text("update identities set status = :s where id = :id"), {"s": status, "id": identity_id})


def _tampered(token: str, **changes) -> str:
    header, _, signature = token.split(".")
    body = json.dumps({**_claims(token), **changes}).encode()
    return f"{header}.{base64.urlsafe_b64encode(body).rstrip(b'=').decode()}.{signature}"


def _iso(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_vc_for_each_verified_identifier_without_values(env):
    person = _person(env, ("mobile", MOBILE), ("email", EMAIL))
    credentials = _get(env, person["id"], "credentials")["credentials"]

    assert len(credentials) == 2
    assert sorted(_claims(c)["vc"]["credentialSubject"]["contactType"] for c in credentials) == [
        "email", "mobile"]
    for token in credentials:
        assert jwt.get_unverified_header(token) == {
            "alg": "ES256", "kid": f"{PLATFORM_DID}#vc-1", "typ": "JWT"}
        claims = _claims(token)
        assert set(claims) == {"iss", "sub", "nbf", "exp", "jti", "vc"}
        assert (claims["iss"], claims["sub"]) == (PLATFORM_DID, person["did"])
        assert claims["exp"] - claims["nbf"] == 365 * 86400
        assert claims["jti"].startswith("urn:aalai:vc:")
        assert claims["vc"]["@context"] == ["https://www.w3.org/2018/credentials/v1"]
        assert claims["vc"]["type"] == ["VerifiableCredential", "AalaiVerifiedContact"]
        subject = claims["vc"]["credentialSubject"]
        assert set(subject) == {"id", "contactType", "verifiedAt"}
        assert subject["id"] == person["did"]
        verified_at = datetime.strptime(subject["verifiedAt"], "%Y-%m-%dT%H:%M:%SZ")
        assert abs(verified_at.replace(tzinfo=timezone.utc).timestamp() - time.time()) < 60
        everything = json.dumps([jwt.get_unverified_header(token), claims])
        assert EMAIL not in everything and MOBILE[3:] not in everything


def test_identity_without_identifiers_has_no_credentials(env):
    person = _person(env)
    assert _get(env, person["id"], "credentials") == {"credentials": []}
    assert _get(env, person["id"], "card")["verified"] == []


@pytest.mark.parametrize("path", ["credentials", "card"])
def test_credentials_and_card_need_sign_in(env, path):
    assert env["client"].get(f"/v1/identity/me/{path}").status_code == 401
    unknown = env["client"].get(f"/v1/identity/me/{path}", headers=env["user_auth"]("usr_unknown"))
    assert unknown.status_code == 404


def test_vc_verifies_and_tampering_fails(env):
    person = _person(env, ("email", EMAIL))
    token = _get(env, person["id"], "credentials")["credentials"][0]

    assert _check_vc(env, token) == {
        "valid": True, "type": "AalaiVerifiedContact", "subject": person["did"], "issuer": PLATFORM_DID,
        "expires_at": _iso(_claims(token)["exp"]), "reason": None}
    other = _person(env)
    assert _check_vc(env, _tampered(token, sub=other["did"])) == {**INVALID_VC, "reason": "invalid"}


@pytest.mark.parametrize("token", ["", "junk", "a.b.c", "\ud800.b.c", "A" * 20000,
                                   base64.urlsafe_b64encode(b"[" * 6000).decode() + ".e30.AA"])
def test_malformed_tokens_are_invalid(env, token):
    # json.dumps escapes a lone surrogate; the client's own encoder cannot send one.
    def post(path, field):
        return env["client"].post(f"/v1/identity/{path}", content=json.dumps({field: token}),
                                  headers={"Content-Type": "application/json"}).json()

    assert post("credentials:verify", "credential") == {**INVALID_VC, "reason": "invalid"}
    assert post("card:verify", "payload") == {"valid": False, "reason": "invalid"}


def test_vc_signed_by_another_key_rejected(env, tmp_path):
    person = _person(env)
    platform = env["app"].state.platform_did
    impostor = PlatformDid(tmp_path / "other-keys", "id.aalai.test")  # same DID and kid, other key
    token = issue_vc(impostor, person["did"], "AalaiVerifiedContact", {})

    with pytest.raises(ValueError):
        verify_vc(platform, token)
    assert _check_vc(env, token) == {**INVALID_VC, "reason": "invalid"}


def test_vc_wrong_algorithm_typ_or_issuer_rejected(env):
    person = _person(env)
    platform = env["app"].state.platform_did
    good = issue_vc(platform, person["did"], "AalaiVerifiedContact", {})
    claims = _claims(good)
    assert verify_vc(platform, good) == claims

    public_pem = platform._key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    header = {"alg": "HS256", "typ": "JWT", "kid": platform.key_id}
    b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()  # noqa: E731
    signed = f"{b64(json.dumps(header).encode())}.{good.split('.')[1]}"
    confused = f"{signed}.{b64(hmac.new(public_pem, signed.encode(), hashlib.sha256).digest())}"

    for token in (jwt.encode(claims, None, algorithm="none", headers={"typ": "JWT"}),
                  confused,
                  platform.sign(claims, "aalai-card+jwt"),
                  platform.sign({**claims, "iss": "did:web:elsewhere.test"}, "JWT")):
        with pytest.raises(ValueError):
            verify_vc(platform, token)


def test_vc_expired_or_not_yet_valid(env):
    person = _person(env, ("email", EMAIL))
    env["clock"].now = 2_000_000_000
    token = _get(env, person["id"], "credentials")["credentials"][0]

    env["clock"].now = 2_000_000_000 - 1
    assert _check_vc(env, token) == {**INVALID_VC, "reason": "not_yet_valid"}
    env["clock"].now = 2_000_000_000 + 365 * 86400
    assert _check_vc(env, token) == {**INVALID_VC, "reason": "expired"}


@pytest.mark.parametrize("status", ["suspended", "deletion_requested", "deleted"])
def test_vc_for_inactive_identity_invalid(env, status):
    person = _person(env, ("email", EMAIL))
    token = _get(env, person["id"], "credentials")["credentials"][0]
    _set_status(env, person["id"], status)
    assert _check_vc(env, token) == {**INVALID_VC, "reason": "identity_inactive"}


def test_tokens_for_an_unknown_subject_are_invalid(env):
    platform = env["app"].state.platform_did
    token = issue_vc(platform, "did:web:id.aalai.test:id:nobody", "AalaiVerifiedContact", {})
    assert _check_vc(env, token) == {**INVALID_VC, "reason": "invalid"}


def test_card_payload_verifies_and_expires_after_300s(env):
    person = _person(env, ("mobile", MOBILE), ("email", EMAIL))
    start = 2_000_000_000
    env["clock"].now = start
    card = _get(env, person["id"], "card")

    assert {k: card[k] for k in ("aalai_id", "did", "kind", "verified", "issued_at")} == {
        "aalai_id": person["id"], "did": person["did"], "kind": "user",
        "verified": ["email", "mobile"], "issued_at": _iso(start)}
    assert set(card) == {"aalai_id", "did", "kind", "verified", "issued_at", "qr_payload", "nfc_uri"}
    payload = card["qr_payload"]
    assert jwt.get_unverified_header(payload) == {
        "alg": "ES256", "kid": f"{PLATFORM_DID}#vc-1", "typ": "aalai-card+jwt"}
    claims = _claims(payload)
    assert set(claims) == {"iss", "sub", "aalai_id", "verified", "jti", "iat", "exp"}
    assert (claims["iss"], claims["sub"], claims["aalai_id"]) == (PLATFORM_DID, person["did"], person["id"])
    assert claims["exp"] - claims["iat"] == 300
    assert is_valid_id(claims["aalai_id"], "usr")
    assert EMAIL not in json.dumps(claims) and MOBILE[3:] not in json.dumps(claims)

    env["clock"].now = start + 299
    assert _check_card(env, payload) == {
        "valid": True, "aalai_id": person["id"], "did": person["did"], "kind": "user",
        "verified": ["email", "mobile"], "expires_at": _iso(start + 300)}
    env["clock"].now = start + 300
    assert _check_card(env, payload) == {"valid": False, "reason": "expired"}


def test_card_and_credential_are_not_interchangeable(env):
    person = _person(env, ("email", EMAIL))
    token = _get(env, person["id"], "credentials")["credentials"][0]
    payload = _get(env, person["id"], "card")["qr_payload"]

    assert _check_card(env, token) == {"valid": False, "reason": "invalid"}
    assert _check_vc(env, payload) == {**INVALID_VC, "reason": "invalid"}
    assert _check_card(env, _tampered(payload, aalai_id="usr_x")) == {"valid": False, "reason": "invalid"}


def test_card_for_suspended_identity_invalid(env):
    person = _person(env)
    payload = _get(env, person["id"], "card")["qr_payload"]
    assert _check_card(env, payload)["valid"] is True
    _set_status(env, person["id"], "suspended")
    assert _check_card(env, payload) == {"valid": False, "reason": "identity_inactive"}


def test_card_payload_rejected_as_access_token(env):
    person = _person(env)
    payload = _get(env, person["id"], "card")["qr_payload"]
    platform = env["app"].state.platform_did
    # The worst case: a verifier that trusts the platform DID key and the card's issuer.
    jwk = platform.document()["verificationMethod"][0]["publicKeyJwk"]
    verifier = TokenVerifier(platform.did, "aalai-platform",
                             JwksCache(lambda: {"keys": [{**jwk, "kid": platform.key_id}]}),
                             SessionRevocations(MemoryKV()))

    with pytest.raises(Unauthorized) as refused:
        verifier.verify(payload)
    assert "MissingRequiredClaimError" in refused.value.message
    # The audience is all it lacks: the same claims with one are accepted.
    with_audience = platform.sign({**_claims(payload), "aud": "aalai-platform"}, "aalai-card+jwt")
    assert verifier.verify(with_audience).sub == person["did"]


def test_nfc_uri_carries_payload(env):
    person = _person(env)
    resp = env["client"].get("/v1/identity/me/card",
                             headers={**env["user_auth"](person["id"]), "Host": "evil.test",
                                      "X-Forwarded-Host": "evil.test"})
    card = resp.json()
    assert card["nfc_uri"] == f"https://id.aalai.test/v1/identity/card:verify?t={card['qr_payload']}"
    # NFC tap handling is a later plan: a GET would put the card into access logs.
    assert env["client"].get(card["nfc_uri"]).status_code == 405
