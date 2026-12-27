from cipher.features import has_otp_request


def test_has_otp_request_requires_a_solicitation() -> None:
    assert not has_otp_request(None)
    assert has_otp_request("OTP ABHI share karo")
    assert not has_otp_request("Your OTP is 123456")
