import time

import jwt
import pytest

from aalai_common.errors import ServiceUnavailable, Unauthorized
from aalai_common.kv import MemoryKV
from aalai_common.testing import TestIssuer
from aalai_common.tokens import JwksCache, SessionRevocations, TokenVerifier


@pytest.fixture
def issuer():
    return TestIssuer()


def test_valid_token_gives_principal(issuer):
    kv = MemoryKV()
    token = issuer.token("usr_01JTEST", scopes=("profile", "vault"), amr=["otp"], client_id="app_X")
    p = issuer.verifier(kv).verify(token)
    assert p.sub == "usr_01JTEST"
    assert p.kind == "user"
    assert p.sid == "ses_test"
    assert p.scopes == ["profile", "vault"]
    assert p.amr == ["otp"]
    assert p.client_id == "app_X"
    assert p.act is None


def test_act_claim_maps_on_behalf_of(issuer):
    token = issuer.token("usr_GUARD", act={"sub": "usr_CHILD"})
    assert issuer.verifier(MemoryKV()).verify(token).act == "usr_CHILD"


def test_hs256_token_rejected(issuer):
    forged = jwt.encode({"sub": "usr_X", "iss": "http://test.aalai", "aud": "aalai-platform",
                         "exp": int(time.time()) + 60, "iat": int(time.time())},
                        "guessable-secret-guessable-secret-0123", algorithm="HS256", headers={"kid": issuer.kid})
    with pytest.raises(Unauthorized):
        issuer.verifier(MemoryKV()).verify(forged)


def test_expired_rejected(issuer):
    with pytest.raises(Unauthorized):
        issuer.verifier(MemoryKV()).verify(issuer.token("usr_X", ttl_s=-30))


def test_wrong_audience_rejected(issuer):
    with pytest.raises(Unauthorized):
        issuer.verifier(MemoryKV()).verify(issuer.token("usr_X", aud="someone-else"))


def test_revoked_session_rejected(issuer):
    kv = MemoryKV()
    verifier = issuer.verifier(kv)
    token = issuer.token("usr_X", sid="ses_GONE")
    SessionRevocations(kv).revoke("ses_GONE")
    with pytest.raises(Unauthorized) as e:
        verifier.verify(token)
    assert e.value.code == "session_revoked"


def test_revocation_store_down_never_skips_a_revocation():
    class DownKV(MemoryKV):
        def get(self, key):
            raise ConnectionError("session store unreachable")

        def set(self, key, value, ttl_s=None):
            raise ConnectionError("session store unreachable")

    revocations = SessionRevocations(DownKV())
    for call in (revocations.is_revoked, revocations.revoke):
        with pytest.raises(ServiceUnavailable) as e:
            call("ses_X")
        assert (e.value.status, e.value.code) == (503, "session_store_unavailable")


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _verifier(fetch, clock, ttl_s=300):
    cache = JwksCache(fetch, ttl_s=ttl_s, refetch_interval_s=30, clock=clock)
    return TokenVerifier("http://test.aalai", "aalai-platform", cache, SessionRevocations(MemoryKV()))


def test_unknown_kid_triggers_single_refetch(issuer):
    calls = []
    other = TestIssuer()

    def fetch():
        calls.append(1)
        return issuer.jwks() if len(calls) == 1 else {"keys": issuer.jwks()["keys"] + other.jwks()["keys"]}

    clock = FakeClock()
    verifier = _verifier(fetch, clock)
    verifier.verify(issuer.token("usr_A"))
    assert len(calls) == 1
    clock.t += 31
    verifier.verify(other.token("usr_B"))  # rotated key: one refetch finds it
    assert len(calls) == 2
    clock.t += 31
    stranger = TestIssuer()
    with pytest.raises(Unauthorized):
        verifier.verify(stranger.token("usr_C"))
    assert len(calls) == 3


def test_unknown_kid_refetch_is_throttled(issuer):
    calls = []

    def fetch():
        calls.append(1)
        return issuer.jwks()

    clock = FakeClock()
    verifier = _verifier(fetch, clock)
    verifier.verify(issuer.token("usr_A"))
    clock.t += 31
    stranger = TestIssuer()
    for _ in range(10):
        with pytest.raises(Unauthorized) as e:
            verifier.verify(stranger.token("usr_C"))
        assert e.value.code == "unknown_key"
    assert len(calls) == 2  # the first load, then at most one refetch per 30 s


def test_jwks_serves_stale_keys_when_refresh_fails(issuer):
    state = {"up": True}

    def fetch():
        if not state["up"]:
            raise ConnectionError("authentication unreachable")
        return issuer.jwks()

    clock = FakeClock()
    verifier = _verifier(fetch, clock, ttl_s=300)
    verifier.verify(issuer.token("usr_A"))
    state["up"] = False
    clock.t += 301  # cache expired, refresh fails
    assert verifier.verify(issuer.token("usr_A")).sub == "usr_A"


def test_jwks_unavailable_without_any_keys_is_503(issuer):
    def fetch():
        raise ConnectionError("authentication unreachable")

    with pytest.raises(ServiceUnavailable) as e:
        _verifier(fetch, FakeClock()).verify(issuer.token("usr_A"))
    assert (e.value.status, e.value.code) == (503, "auth_keys_unavailable")


def test_missing_sub_rejected(issuer):
    token = issuer.token("usr_X")
    claims = jwt.decode(token, options={"verify_signature": False})
    del claims["sub"]
    bad = jwt.encode(claims, issuer.private_key, algorithm="ES256", headers={"kid": issuer.kid})
    with pytest.raises(Unauthorized):
        issuer.verifier(MemoryKV()).verify(bad)


def test_garbage_token_rejected(issuer):
    with pytest.raises(Unauthorized):
        issuer.verifier(MemoryKV()).verify("not-a-jwt")
