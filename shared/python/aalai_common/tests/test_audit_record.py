import pytest

from aalai_common.audit import AuditRecord, audit_event


def _rec(**kw):
    base = dict(source_service="probe", actor_id="usr_A", actor_type="user", action="x.y", result="success")
    base.update(kw)
    return AuditRecord(**base)


@pytest.mark.parametrize("details", [
    {"email": "a@b.c"},
    {"user": {"Email": "x"}},
    {"items": [{"ok": 1}, {"Mobile": "9"}]},
    {"OTP": "123456"},
])
def test_audit_rejects_pii_keys(details):
    with pytest.raises(ValueError):
        _rec(details=details)


def test_audit_allows_non_personal_details():
    r = _rec(details={"fields": ["name", "dob"], "count": 2})  # field *names* as values are fine
    assert r.id.startswith("aud_")


def test_audit_event_shape():
    r = _rec(tenant_id="ten_T")
    e = audit_event(r)
    assert (e.type, e.source, e.tenantid) == ("audit.recorded", "probe", "ten_T")
    assert e.data["id"] == r.id
