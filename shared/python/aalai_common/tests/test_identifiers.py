import pytest

from aalai_common.identifiers import mask_identifier, normalize_identifier


@pytest.mark.parametrize("value,expected", [
    ("+91 98765 43210", "+919876543210"),
    ("09876543210", "+919876543210"),
    ("9876543210", "+919876543210"),
    ("0091-98765-43210", "+919876543210"),
    (" (+91) 98765.43210 ", "+919876543210"),
    ("+1 415 555 0100", "+14155550100"),
    # The trunk 0 written after +91 is one number, not a second identity.
    ("+91 (0) 98765 43210", "+919876543210"),
    ("+91 0 98765 43210", "+919876543210"),
    ("+91-0-9876543210", "+919876543210"),
    ("0091 0 98765 43210", "+919876543210"),
])
def test_normalize_mobile_variants(value, expected):
    assert normalize_identifier("mobile", value) == expected


@pytest.mark.parametrize("value", [
    "12345", "+0123456789", "abc", "", "5876543210", "+1234567890123456",
    "+91९८७६५४३२१०",  # non-ASCII digits would be a second spelling of one person
    "+91 12345 67890",  # an Indian mobile number starts with 6 to 9
    "+91 98765 4321",  # and has ten digits
    "+91 98765 432100", "+91 0 0 98765 43210", "+91 (0) 12345 67890",
])
def test_normalize_mobile_rejects(value):
    with pytest.raises(ValueError) as e:
        normalize_identifier("mobile", value)
    assert not value or value not in str(e.value)  # the value is personal data


def test_normalize_email():
    assert normalize_identifier("email", " User@Example.COM ") == "user@example.com"
    longest = "a" * 242 + "@example.com"
    assert normalize_identifier("email", longest) == longest
    for bad in ["a@b", "", "a b@example.com", "a@@example.com", "a" + longest]:
        with pytest.raises(ValueError):
            normalize_identifier("email", bad)


def test_unknown_identifier_type_rejected():
    with pytest.raises(ValueError):
        normalize_identifier("fax", "9876543210")


def test_mask_identifier():
    assert mask_identifier("email", "ravi@example.com") == "r***@example.com"
    assert mask_identifier("mobile", "+919876543210") == "+91******3210"
