from cipher.features import message_length


def test_message_length_handles_empty_and_hinglish_text() -> None:
    assert message_length(None) == 0
    assert message_length("Kya haal?") == 9
