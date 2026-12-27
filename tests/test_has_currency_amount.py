from cipher.features import has_currency_amount


def test_has_currency_amount_handles_indian_currency_and_empty_input() -> None:
    assert not has_currency_amount("")
    assert has_currency_amount("Pay Rs. 1,250 today")
    assert has_currency_amount("Cashback ₹500")
