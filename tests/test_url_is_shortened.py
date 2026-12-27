from cipher.features import url_is_shortened


def test_url_is_shortened_handles_shortened_and_regular_urls() -> None:
    assert not url_is_shortened("")
    assert url_is_shortened("CLICK BIT.LY/offer NOW")
    assert not url_is_shortened("https://secure.bank.in/verify")
