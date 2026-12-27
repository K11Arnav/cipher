from cipher.features import clean_text


def test_clean_text_handles_empty_hinglish_and_unicode() -> None:
    assert clean_text(None) == ""
    assert clean_text("  KYA\u00a0HAAL hai?  ") == "kya haal hai?"
