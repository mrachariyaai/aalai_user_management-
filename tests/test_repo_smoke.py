def test_common_importable():
    import aalai_common

    assert aalai_common.__version__  # the exact value is checked in tests/test_versions.py
