from cipher.features import has_url


def test_has_url_handles_empty_and_multiple_urls() -> None:
    assert not has_url(None)
    assert has_url("Visit https://a.in and http://b.in")
