import time

import pytest

from cipher.pii import RedactionResult, redact_pii


def test_empty_and_none_input_never_crash() -> None:
    for value in (None, "", "   "):
        result = redact_pii(value)
        assert isinstance(result, RedactionResult)
        assert result.entities_found == {}
        assert not result.pii_detected
    assert redact_pii("").redacted_text == ""


def test_unicode_input_without_pii_is_untouched() -> None:
    text = "नमस्ते 🙏 आपका दिन शुभ हो। Привет!"
    result = redact_pii(text)
    assert result.redacted_text == text
    assert not result.pii_detected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Your OTP is 482913. Do not share.", "Your OTP is <OTP>. Do not share."),
        ("482913 is your OTP for login", "<OTP> is your OTP for login"),
        ("Verification code: 7712", "Verification code: <OTP>"),
        ("Use passcode 99887766 to sign in", "Use passcode <OTP> to sign in"),
        ("CVV 1234 entered", "CVV <OTP> entered"),
    ],
)
def test_otp_codes_are_masked(text: str, expected: str) -> None:
    result = redact_pii(text)
    assert result.redacted_text == expected
    assert result.entities_found["OTP"] == 1


def test_amounts_near_pin_keyword_are_not_otps() -> None:
    result = redact_pii("Enter UPI PIN to receive Rs 5000 cashback")
    assert result.redacted_text == "Enter UPI PIN to receive Rs 5000 cashback"
    assert "OTP" not in result.entities_found


def test_pan_is_masked() -> None:
    result = redact_pii("PAN ABCDE1234F linked")
    assert result.redacted_text == "PAN <PAN> linked"
    assert result.entities_found == {"PAN": 1}


@pytest.mark.parametrize("aadhaar", ["2345 6789 0123", "2345-6789-0123"])
def test_aadhaar_is_masked(aadhaar: str) -> None:
    result = redact_pii(f"Aadhaar {aadhaar} verified")
    assert result.redacted_text == "Aadhaar <AADHAAR> verified"
    assert result.entities_found == {"AADHAAR": 1}


def test_aadhaar_like_reference_and_url_are_not_masked_as_aadhaar() -> None:
    assert "AADHAAR" not in redact_pii("Ref no: 2345 6789 0123").entities_found
    assert "AADHAAR" not in redact_pii("https://x.in/2345-6789-0123").entities_found


def test_luhn_valid_card_is_masked_as_card() -> None:
    result = redact_pii("Card 4111 1111 1111 1111 charged")
    assert result.redacted_text == "Card <CARD> charged"
    assert result.entities_found == {"CARD": 1}


def test_long_non_luhn_number_is_masked_as_account() -> None:
    result = redact_pii("Credited to account 123456789012345")
    assert result.redacted_text == "Credited to account <ACCOUNT>"
    assert result.entities_found == {"ACCOUNT": 1}


@pytest.mark.parametrize(
    "text, expected, entity",
    [
        ("A/C X1234 debited", "A/C <ACCOUNT> debited", "ACCOUNT"),
        ("Acct XXXX5678 credited", "Acct <ACCOUNT> credited", "ACCOUNT"),
        ("Balance in XX9012 is low", "Balance in <ACCOUNT> is low", "ACCOUNT"),
        ("HDFC Bank card ending 4421", "HDFC Bank card ending <CARD>", "CARD"),
        ("Account ending with 7788 debited", "Account ending with <ACCOUNT> debited", "ACCOUNT"),
    ],
)
def test_masked_accounts_and_cards(text: str, expected: str, entity: str) -> None:
    result = redact_pii(text)
    assert result.redacted_text == expected
    assert result.entities_found == {entity: 1}


def test_upi_reference_number_is_preserved() -> None:
    result = redact_pii("Refno 436512345678 for UPI txn")
    assert result.redacted_text == "Refno 436512345678 for UPI txn"


@pytest.mark.parametrize(
    "text",
    [
        "Call +91 98765 43210 now",
        "Call +919876543210 now",
        "Call 9876543210 now",
        "Call +1 (415) 555-2671 now",
        "Call 0091-98765-43210 now",
    ],
)
def test_phone_numbers_are_masked(text: str) -> None:
    result = redact_pii(text)
    assert result.redacted_text == "Call <PHONE> now"
    assert result.entities_found == {"PHONE": 1}


def test_toll_free_and_short_numbers_are_not_phones() -> None:
    assert "PHONE" not in redact_pii("Call 1800111109 for help").entities_found
    assert "PHONE" not in redact_pii("Order 12345 shipped").entities_found


def test_upi_ids_and_emails() -> None:
    result = redact_pii("Pay rahul.k@okaxis or shop@ybl, mail rahul.k@gmail.com")
    assert result.redacted_text == "Pay <UPI_ID> or <UPI_ID>, mail <EMAIL>"
    assert result.entities_found == {"EMAIL": 1, "UPI_ID": 2}


def test_combined_message_redacts_every_entity() -> None:
    text = (
        "PAN ABCDE1234F, Aadhaar 2345 6789 0123, call +91 98765 43210, pay rahul@paytm, "
        "mail a.b@example.co.in, card 4111 1111 1111 1111, A/C XX1234. Your OTP is 482913"
    )
    result = redact_pii(text)
    assert result.pii_detected
    assert result.entities_found == {
        "AADHAAR": 1,
        "ACCOUNT": 1,
        "CARD": 1,
        "EMAIL": 1,
        "OTP": 1,
        "PAN": 1,
        "PHONE": 1,
        "UPI_ID": 1,
    }
    for secret in ("ABCDE1234F", "2345 6789 0123", "98765", "rahul@paytm", "a.b@example", "4111", "482913"):
        assert secret not in result.redacted_text


def test_redaction_is_deterministic() -> None:
    text = "OTP 123456 for card 4111111111111111, call 9876543210"
    assert redact_pii(text) == redact_pii(text)


def test_redaction_is_fast() -> None:
    text = (
        "Dear customer, OTP 482913 for txn of Rs 2,500 on card XX4421. Call +91 98765 43210 or "
        "mail help@bank.com. PAN ABCDE1234F. Do not share."
    )
    iterations = 500
    start = time.perf_counter()
    for _ in range(iterations):
        redact_pii(text)
    average_ms = (time.perf_counter() - start) / iterations * 1000
    assert average_ms < 0.5
