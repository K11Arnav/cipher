from cipher.features import special_char_ratio


def test_special_char_ratio_handles_empty_obfuscation_and_unicode() -> None:
    assert special_char_ratio("") == 0.0
    assert special_char_ratio("A! 1") == 0.25
    assert special_char_ratio("Kya h@al hai?") > 0.0
