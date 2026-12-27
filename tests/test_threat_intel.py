import time

import pytest

from cipher.features import has_otp_request
from cipher.threat_intel import (
    BRAND_OFFICIAL_DOMAINS,
    NormalizationResult,
    SenderAnalysis,
    ThreatAnalysis,
    ThreatSignal,
    UrlAnalysis,
    analyze_message_threats,
    analyze_sender,
    analyze_urls,
    levenshtein,
    normalize_adversarial_text,
)

LEGIT_HDFC_OTP = (
    "123456 is your OTP for txn of Rs 2,500.00 at AMAZON on HDFC Bank card ending 4421. "
    "Valid for 10 mins. Do not share OTP with anyone. -HDFC Bank"
)
LEGIT_SBI_UPI = (
    "Dear UPI user A/C X1234 debited by 500.00 on date 27Dec24 trf to MERCHANT Refno 436512345678. "
    "If not u? call 1800111109. -SBI"
)
KYC_TOP_SCAM = (
    "Dear customer, your SBI YONO account will be blocked today. Update your PAN/KYC immediately: "
    "http://sbi-kyc-update.top/login"
)
UPI_CASHBACK_SCAM = (
    "Congratulations! You have won Rs 5000 cashback from PhonePe. Enter UPI PIN to receive it at phonepe-reward.xyz"
)
EVASION_SCAM = "URG3NT: Y0ur H D F C a/c is bl0cked. V3rify K Y C at hdfc-verify.xyz"
INDIA_POST_SCAM = (
    "India Post: Your parcel is on hold due to incomplete address. Update within 24 hrs: "
    "https://indiapost-track.cc/redeliver"
)
JOB_SCAM = (
    "Hi! Part time job offer. Earn Rs 3000-8000 daily by liking YouTube videos. Work from home. "
    "WhatsApp: wa.me/919876543210"
)
SPOOFED_HDFC = "AD-HDFC0K-S: Your HDFC Bank account is suspended. Verify now at http://bit.ly/3xYz9"
TRAI_SCAM = "TRAI: Your SIM will be blocked in 2 hours due to illegal activity. Press 9 to speak to officer."


# ---------------------------------------------------------------------------
# has_otp_request (features.py fix)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "text",
    [
        "Do not share OTP with anyone",
        "Don't share your OTP with anyone",
        "Never share your PIN or CVV",
        "Please do not share the OTP. HDFC Bank",
        "OTP is 1234. Never disclose it to anyone",
        "Do not disclose your CVV",
        "Never reveal your UPI PIN",
        "Bank will never ask you to share your OTP",
        "123456 is your OTP. Valid for 10 mins. Do not share OTP with anyone.",
    ],
)
def test_has_otp_request_ignores_protective_phrasing(text: str) -> None:
    assert not has_otp_request(text)


@pytest.mark.parametrize(
    "text",
    [
        "OTP ABHI share karo",
        "Please share your OTP",
        "Enter your UPI PIN to claim",
        "Verify your CVV",
        "Do not share with others, just send the OTP to our agent",
    ],
)
def test_has_otp_request_still_detects_solicitations(text: str) -> None:
    assert has_otp_request(text)


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

def test_normalization_of_clean_text_is_a_noop() -> None:
    result = normalize_adversarial_text("Your order has shipped.")
    assert isinstance(result, NormalizationResult)
    assert result.techniques == []
    assert result.obfuscation_score == 0.0
    assert result.deobfuscated_text == "your order has shipped."


def test_normalization_handles_empty_input() -> None:
    for value in (None, ""):
        result = normalize_adversarial_text(value)
        assert result.normalized_text == "" and result.deobfuscated_text == ""
        assert result.obfuscation_score == 0.0


def test_zero_width_chars_are_stripped() -> None:
    result = normalize_adversarial_text("ver\u200bify y\u200cour acc\ufeffount\u00ad now")
    assert result.normalized_text == "verify your account now"
    assert "zero_width_chars" in result.techniques
    assert result.obfuscation_score > 0


def test_homoglyphs_are_folded() -> None:
    # Cyrillic а, е, о, р, с, і mixed with Latin.
    result = normalize_adversarial_text("Yоur ассоunt is blосkеd, раy now vіa link")
    assert result.normalized_text == "Your account is blocked, pay now via link"
    assert "homoglyph_substitution" in result.techniques


def test_fullwidth_chars_are_folded() -> None:
    result = normalize_adversarial_text("ＵＲＧＥＮＴ verify")
    assert result.normalized_text == "URGENT verify"
    assert "homoglyph_substitution" in result.techniques


def test_genuine_cyrillic_words_are_not_folded() -> None:
    result = normalize_adversarial_text("Привет друг")
    assert result.normalized_text == "Привет друг"
    assert "homoglyph_substitution" not in result.techniques


@pytest.mark.parametrize(
    "token, expected",
    [("URG3NT", "urgent"), ("bl0cked", "blocked"), ("V3rify", "verify"), ("Y0ur", "your"), ("4ccount", "account"), ("p@yment", "payment")],
)
def test_leetspeak_is_decoded(token: str, expected: str) -> None:
    result = normalize_adversarial_text(f"{token} now")
    assert result.deobfuscated_text == f"{expected} now"
    assert "leetspeak_evasion" in result.techniques


@pytest.mark.parametrize("text", ["Rs500 credited", "Win10 update", "4G pack", "Ref AB12CD", "mail user1@gmail.com", "1st prize"])
def test_leetspeak_ignores_ordinary_alphanumerics(text: str) -> None:
    assert "leetspeak_evasion" not in normalize_adversarial_text(text).techniques


@pytest.mark.parametrize(
    "text, expected",
    [("H D F C bank", "hdfc bank"), ("share O T P", "share otp"), ("update K Y C", "update kyc"), ("U P I id", "upi id")],
)
def test_spaced_tokens_are_collapsed(text: str, expected: str) -> None:
    result = normalize_adversarial_text(text)
    assert result.deobfuscated_text == expected
    assert "spaced_evasion" in result.techniques


def test_combined_evasion_scores_higher() -> None:
    result = normalize_adversarial_text(EVASION_SCAM)
    assert result.deobfuscated_text == "urgent: your hdfc a/c is blocked. verify kyc at hdfc-verify.xyz"
    assert set(result.techniques) == {"leetspeak_evasion", "spaced_evasion"}
    assert 0.3 <= result.obfuscation_score <= 1.0


def test_obfuscation_score_is_bounded() -> None:
    text = "\u200b" * 50 + "ＵＲＧ３ＮＴ Yоur ассоunt bl0cked V3rify H D F C O T P K Y C " * 5
    assert normalize_adversarial_text(text).obfuscation_score <= 1.0


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

def test_url_extraction_variants() -> None:
    result = analyze_urls(
        "Go to https://example.com/a, www.test.in/b, bit.ly/abc, wa.me/9198, t.me/joinx, lucky.top and Mr.Sharma"
    )
    assert isinstance(result, UrlAnalysis)
    assert result.urls == ["https://example.com/a", "www.test.in/b", "bit.ly/abc", "wa.me/9198", "t.me/joinx", "lucky.top"]
    assert result.shortened_urls == ["bit.ly/abc"]
    assert result.off_platform_lures == ["wa.me/9198", "t.me/joinx"]
    assert result.suspicious_tld_domains == ["lucky.top"]


@pytest.mark.parametrize("shortener", ["bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "shorturl.at", "is.gd", "rebrand.ly", "ow.ly", "t.co", "tiny.cc"])
def test_shorteners_detected(shortener: str) -> None:
    assert analyze_urls(f"click {shortener}/x1Y").shortened_urls == [f"{shortener}/x1Y"]


def test_ip_literal_and_punycode() -> None:
    result = analyze_urls("Login http://192.168.10.5/sbi or https://xn--hdfcbnk-9za.com/kyc")
    assert result.ip_literal_urls == ["http://192.168.10.5/sbi"]
    assert result.punycode_domains == ["xn--hdfcbnk-9za.com"]


def test_idn_unicode_domain_is_reported_as_punycode() -> None:
    result = analyze_urls("Visit https://pаypal.com/login")  # Cyrillic а
    assert result.punycode_domains and result.punycode_domains[0].startswith("xn--")


def test_userinfo_trick_uses_real_host() -> None:
    result = analyze_urls("http://sbi.co.in@evil-login.top/x")
    assert result.domains == ["evil-login.top"]
    assert result.suspicious_tld_domains == ["evil-login.top"]


@pytest.mark.parametrize(
    "domain, brand",
    [
        ("sbi-kyc-update.top", "sbi"),
        ("indiapost-track.cc", "indiapost"),
        ("hdfc-verify.xyz", "hdfc"),
        ("paytm-cashback.online", "paytm"),
        ("secure.hdfcbank-login.com", "hdfc"),
        ("amazon-refund.site", "amazon"),
    ],
)
def test_brand_impersonation_in_domain(domain: str, brand: str) -> None:
    result = analyze_urls(f"Visit http://{domain}/x")
    assert {"brand": brand, "domain": domain, "source": "domain"} in result.impersonated_brands


@pytest.mark.parametrize("url", ["https://www.onlinesbi.sbi/", "https://netbanking.hdfcbank.com/", "https://www.indiapost.gov.in/track", "https://www.amazon.in/deal"])
def test_official_brand_domains_are_not_impersonation(url: str) -> None:
    result = analyze_urls(f"Visit {url}")
    assert result.impersonated_brands == []
    assert result.suspicious_tld_domains == []


def test_allowlisted_domain_is_not_flagged() -> None:
    result = analyze_urls("SBI: visit sbi-rewards.top", allowlist_domains={"sbi-rewards.top"})
    assert result.impersonated_brands == []
    assert result.suspicious_tld_domains == []


def test_text_brand_claim_with_non_official_link() -> None:
    result = analyze_urls("HDFC Bank: your card is ready, activate at https://card-activation.in/x")
    assert {"brand": "hdfc", "domain": "card-activation.in", "source": "text_claim"} in result.impersonated_brands


def test_text_brand_claim_excludes_official_and_commerce_links() -> None:
    assert analyze_urls("HDFC Bank offer: 10% off on myntra.com").impersonated_brands == []
    assert analyze_urls("SBI: login at https://onlinesbi.sbi").impersonated_brands == []
    assert analyze_urls("HDFC card: offer on amazon.in").impersonated_brands == []


def test_brand_official_domains_cover_required_brands() -> None:
    required = {
        "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "gpay", "npci", "upi", "indiapost", "fedex",
        "dhl", "bluedart", "amazon", "flipkart", "trai", "uidai", "aadhaar", "epfo", "incometax", "paypal",
        "apple", "usps", "irs", "chase",
    }
    assert required <= set(BRAND_OFFICIAL_DOMAINS)


def test_urls_empty_input() -> None:
    assert analyze_urls("") == UrlAnalysis()
    assert analyze_urls(None) == UrlAnalysis()


# ---------------------------------------------------------------------------
# Sender analysis
# ---------------------------------------------------------------------------

def test_levenshtein() -> None:
    assert levenshtein("HDFCBK", "HDFCBK") == 0
    assert levenshtein("HDFC0K", "HDFCBK") == 1
    assert levenshtein("kitten", "sitting") == 3


def test_verified_dlt_sender_with_suffix() -> None:
    result = analyze_sender("Your OTP is 1234", "VM-HDFCBK-S")
    assert isinstance(result, SenderAnalysis)
    assert result.normalized_header == "HDFCBK"
    assert result.sender_type == "dlt_header"
    assert result.dlt_category == "service"
    assert result.is_verified_dlt
    assert result.spoofed_target is None and result.brand_mismatch is None


@pytest.mark.parametrize("suffix, category", [("T", "transactional"), ("P", "promotional"), ("G", "government"), ("S", "service")])
def test_dlt_suffix_categories(suffix: str, category: str) -> None:
    assert analyze_sender("hi", f"JD-SBIUPI-{suffix}").dlt_category == category


def test_embedded_sender_prefix_is_parsed() -> None:
    result = analyze_sender("VK-HDFCBK: Rs 500 debited from A/c XX1234")
    assert result.raw_sender == "VK-HDFCBK"
    assert result.is_verified_dlt
    numeric = analyze_sender("+919876543210: hello")
    assert numeric.sender_type == "personal_number"
    assert numeric.normalized_header == "+919876543210"


def test_leading_word_is_not_treated_as_sender() -> None:
    assert analyze_sender("URGENT: call now").raw_sender is None


@pytest.mark.parametrize(
    "sender, target",
    [("AD-HDFC0K", "HDFCBK"), ("AD-HDFC0K-S", "HDFCBK"), ("VM-SB1BNK", "SBIBNK"), ("JM-IC1CIB", "ICICIB"), ("AX-AXI5BK", "AXISBK")],
)
def test_spoofed_lookalike_sender(sender: str, target: str) -> None:
    result = analyze_sender("Your account is blocked", sender)
    assert not result.is_verified_dlt
    assert result.spoofed_target == target


def test_unrelated_unverified_header_is_not_spoofed() -> None:
    result = analyze_sender("Big sale today", "AD-MYNTRA-P")
    assert result.spoofed_target is None
    assert not result.is_verified_dlt
    assert result.brand_mismatch is None


def test_allowlist_and_blocklist_senders() -> None:
    assert analyze_sender("hello", "AD-MYSHOP", allowlist_senders={"MYSHOP"}).is_verified_dlt
    assert not analyze_sender("hello", "VM-HDFCBK", blocklist_senders={"VM-HDFCBK"}).is_verified_dlt


@pytest.mark.parametrize(
    "message, sender, brand",
    [
        ("Your SBI YONO account will be blocked", "+919812345678", "sbi"),
        ("HDFC Bank: update your KYC", "9876543210", "hdfc"),
        ("India Post parcel pending delivery", "+447700900123", "indiapost"),
        ("ICICI Bank alert: account locked", "AD-OFFERS", "icici"),
    ],
)
def test_brand_sender_mismatch(message: str, sender: str, brand: str) -> None:
    assert analyze_sender(message, sender).brand_mismatch == brand


def test_no_mismatch_without_sender_or_from_verified_header() -> None:
    assert analyze_sender("Your SBI account is active").brand_mismatch is None
    assert analyze_sender("Your SBI account is active", "VM-SBIINB").brand_mismatch is None


# ---------------------------------------------------------------------------
# Full threat analysis: real-world cases
# ---------------------------------------------------------------------------

def _ids(analysis: ThreatAnalysis) -> set[str]:
    return {signal.id for signal in analysis.signals}


def test_legit_hdfc_otp_is_protective() -> None:
    analysis = analyze_message_threats(LEGIT_HDFC_OTP, sender_id="VM-HDFCBK-S")
    assert analysis.is_protective_transactional
    assert analysis.scam_category == "legit_transactional_otp"
    assert analysis.threat_boost < 0
    assert "credential_harvest" not in _ids(analysis)
    assert all(signal.severity == "safe" for signal in analysis.signals)


def test_legit_hdfc_otp_without_sender_is_still_protective() -> None:
    analysis = analyze_message_threats(LEGIT_HDFC_OTP)
    assert analysis.is_protective_transactional
    assert analysis.scam_category == "legit_transactional_otp"


def test_legit_sbi_upi_alert_is_protective() -> None:
    analysis = analyze_message_threats(LEGIT_SBI_UPI, sender_id="VM-SBIUPI-T")
    assert analysis.is_protective_transactional
    assert analysis.scam_category == "legit_transactional_otp"
    assert analysis.threat_boost < 0
    assert "upi_pin_collect_fraud" not in _ids(analysis)


def test_kyc_top_scam() -> None:
    analysis = analyze_message_threats(KYC_TOP_SCAM, sender_id="+919812345678")
    assert analysis.scam_category == "kyc_banking_phishing"
    assert not analysis.is_protective_transactional
    assert {"brand_impersonation_domain", "url_suspicious_tld", "kyc_account_phishing", "brand_sender_mismatch"} <= _ids(analysis)
    assert analysis.threat_boost >= 0.8


def test_upi_cashback_scam() -> None:
    analysis = analyze_message_threats(UPI_CASHBACK_SCAM)
    assert analysis.scam_category == "upi_payment_fraud"
    assert {"upi_pin_collect_fraud", "brand_impersonation_domain", "url_suspicious_tld"} <= _ids(analysis)
    assert analysis.threat_boost >= 0.8


def test_leetspeak_homoglyph_spaced_evasion_scam() -> None:
    analysis = analyze_message_threats(EVASION_SCAM)
    assert analysis.scam_category == "kyc_banking_phishing"
    assert {"adversarial_obfuscation", "brand_impersonation_domain", "kyc_account_phishing"} <= _ids(analysis)
    assert analysis.threat_boost >= 0.8


def test_homoglyph_scam_detected_after_folding() -> None:
    analysis = analyze_message_threats("Yоur SBI ассоunt is blосkеd. Updаte KYC at sbi-kyc.top")
    assert "homoglyph_substitution" in analysis.normalization.techniques
    assert analysis.scam_category == "kyc_banking_phishing"
    assert "kyc_account_phishing" in _ids(analysis)


def test_india_post_parcel_scam() -> None:
    analysis = analyze_message_threats(INDIA_POST_SCAM)
    assert analysis.scam_category == "delivery_customs_smishing"
    assert {"delivery_smishing", "brand_impersonation_domain", "url_suspicious_tld"} <= _ids(analysis)


def test_customs_fee_scam() -> None:
    analysis = analyze_message_threats("FedEx: Your package is awaiting customs fee of Rs 49. Pay at fedex-pay.click")
    assert analysis.scam_category == "delivery_customs_smishing"


def test_whatsapp_job_scam() -> None:
    analysis = analyze_message_threats(JOB_SCAM)
    assert analysis.scam_category == "job_task_scam"
    assert {"job_task_scam", "off_platform_lure"} <= _ids(analysis)
    assert analysis.threat_boost >= 0.5


@pytest.mark.parametrize("offer", ["Earn Rs.250 per task", "Make Rs.12,000 weekly", "Earn ₹50 per review"])
def test_paid_task_invitation_with_messaging_link(offer: str) -> None:
    analysis = analyze_message_threats(f"{offer}. Join us at https://t.me/example")
    assert {"job_task_scam", "off_platform_lure"} <= _ids(analysis)
    assert analysis.url_analysis.links[0].verdict == "UNKNOWN"


def test_chat_invite_alone_is_not_a_job_scam() -> None:
    analysis = analyze_message_threats("Join the school group at https://t.me/example")
    assert "job_task_scam" not in _ids(analysis)


def test_spoofed_hdfc_sender() -> None:
    analysis = analyze_message_threats(SPOOFED_HDFC)
    assert analysis.sender_analysis.spoofed_target == "HDFCBK"
    assert analysis.sender_analysis.dlt_category == "service"
    assert {"spoofed_sender", "url_shortened", "kyc_account_phishing"} <= _ids(analysis)
    assert analysis.scam_category == "kyc_banking_phishing"
    assert analysis.threat_boost == 1.0


def test_spoofed_sender_blocks_protective_status() -> None:
    analysis = analyze_message_threats(LEGIT_HDFC_OTP, sender_id="AD-HDFC0K")
    assert not analysis.is_protective_transactional
    assert "spoofed_sender" in _ids(analysis)


def test_protective_markers_with_malicious_link_are_not_protective() -> None:
    message = "Your OTP is 4821. Do not share OTP. Your account will be blocked, verify at bit.ly/kyc12"
    analysis = analyze_message_threats(message)
    assert not analysis.is_protective_transactional
    assert analysis.scam_category == "kyc_banking_phishing"


def test_trai_disconnection_extortion() -> None:
    analysis = analyze_message_threats(TRAI_SCAM)
    assert analysis.scam_category == "impersonation_extortion"
    assert "authority_extortion" in _ids(analysis)


def test_digital_arrest_extortion() -> None:
    analysis = analyze_message_threats(
        "This is Mumbai Police cyber crime. A FedEx parcel in your name was seized with drugs. You are under digital arrest."
    )
    assert analysis.scam_category == "impersonation_extortion"


def test_lottery_kbc_scam() -> None:
    analysis = analyze_message_threats("Congratulations! You won Rs 25 lakh in KBC lucky draw. Claim your prize: kbc-prize.vip")
    assert analysis.scam_category == "lottery_prize_scam"
    assert "lottery_prize" in _ids(analysis)


def test_otp_credential_theft() -> None:
    analysis = analyze_message_threats("Hi, I sent you a code by mistake. Please share your OTP with me")
    assert analysis.scam_category == "otp_credential_theft"
    assert "credential_harvest" in _ids(analysis)


def test_promotional_message() -> None:
    analysis = analyze_message_threats("Myntra End of Season Sale! Flat 50% off. Shop now at myntra.com T&C", "AD-MYNTRA-P")
    assert analysis.scam_category == "promotional_spam"
    assert analysis.url_analysis.impersonated_brands == []


def test_benign_personal_message() -> None:
    analysis = analyze_message_threats("Hey, are we meeting at 5pm today?")
    assert analysis.scam_category == "legit_general"
    assert analysis.signals == []
    assert analysis.threat_boost == 0


def test_blocklists_raise_critical_signals() -> None:
    analysis = analyze_message_threats(
        "Hello visit promo-site.com", sender_id="AD-SPAMMR", blocklist_senders={"SPAMMR"}, blocklist_domains={"promo-site.com"}
    )
    assert {"blocklisted_sender", "blocklisted_domain"} <= _ids(analysis)


def test_empty_message() -> None:
    analysis = analyze_message_threats("")
    assert analysis.scam_category == "legit_general"
    assert analysis.threat_boost == 0


def test_signals_are_well_formed_and_boost_bounded() -> None:
    for message in (LEGIT_HDFC_OTP, LEGIT_SBI_UPI, KYC_TOP_SCAM, UPI_CASHBACK_SCAM, EVASION_SCAM, INDIA_POST_SCAM, JOB_SCAM, SPOOFED_HDFC, TRAI_SCAM):
        analysis = analyze_message_threats(message)
        assert -0.5 <= analysis.threat_boost <= 1.0
        for signal in analysis.signals:
            assert isinstance(signal, ThreatSignal)
            assert signal.severity in ("critical", "high", "medium", "low", "safe")
            assert (signal.score_impact < 0) == (signal.severity == "safe")


def test_to_dict_is_serializable() -> None:
    import json

    payload = analyze_message_threats(KYC_TOP_SCAM, sender_id="+919812345678").to_dict()
    assert set(payload) == {
        "normalization", "url_analysis", "sender_analysis", "signals", "scam_category",
        "is_protective_transactional", "threat_boost",
    }
    assert payload["scam_category"] == "kyc_banking_phishing"
    assert isinstance(payload["signals"][0], dict)
    json.dumps(payload)


def test_analysis_is_fast() -> None:
    messages = [LEGIT_HDFC_OTP, LEGIT_SBI_UPI, KYC_TOP_SCAM, UPI_CASHBACK_SCAM, EVASION_SCAM, INDIA_POST_SCAM, JOB_SCAM, SPOOFED_HDFC, TRAI_SCAM]
    for message in messages:  # warm-up
        analyze_message_threats(message)
    iterations = 100
    start = time.perf_counter()
    for _ in range(iterations):
        for message in messages:
            analyze_message_threats(message)
    average_ms = (time.perf_counter() - start) / (iterations * len(messages)) * 1000
    assert average_ms < 1.5
