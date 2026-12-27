"""Fast, deterministic, regex-based PII redaction for SMS text (DPDP Act / GDPR / PCI-DSS).

All patterns are pre-compiled and applied in a fixed order so that more specific entities
(OTP codes, formatted Aadhaar numbers, long card/account numbers) are masked before broader
ones (phone numbers). The module is pure Python, network-free and never raises on empty or
unicode input.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

__all__ = ["RedactionResult", "redact_pii"]

OTP_KEYWORDS = r"(?:otp|one[\s-]?time[\s-]?password|verification\s+code|passcode|pass\s+code|code|pin|cvv|verification)"

# "OTP is 123456", "code: 4821", "CVV 123?" -> digits after a keyword (non-digit gap up to 25 chars).
OTP_AFTER_KEYWORD = re.compile(rf"\b{OTP_KEYWORDS}\b([^\d\n<]{{0,25}}?)(?<![\d.,])(\d{{4,8}})(?![\d,.]\d|\w)", re.IGNORECASE)
# "123456 is your OTP", "4821 is the verification code".
OTP_BEFORE_KEYWORD = re.compile(
    rf"(?<![\w+.,])(\d{{4,8}})(?=\s*(?:is|as)\s+(?:your|the|ur)?\s*(?:\w+\s+){{0,2}}?{OTP_KEYWORDS}\b)",
    re.IGNORECASE,
)
CURRENCY_TAIL = re.compile(r"(?:rs\.?|inr|₹|\$|usd|amt|amount|bal)\s*[:.]?\s*$", re.IGNORECASE)
REFERENCE_TAIL = re.compile(
    r"(?:ref(?:erence)?|utr|txn|transaction|order|rrn|imps|neft|upi)\s*(?:no|num|number|id|#)?\.?\s*[:\-#]?\s*$",
    re.IGNORECASE,
)

AADHAAR_PATTERN = re.compile(r"(?<![\w/.\-=])(?<!\d[ \-])[2-9]\d{3}([ \-])\d{4}\1\d{4}(?![\w/\-=]|\.\w|[ \-]\d)")
LONG_NUMBER_PATTERN = re.compile(r"(?<![\w+/=.\-])\d(?:[ \-]?\d){11,18}(?![\w/=]|\.\w)")
PHONE_PATTERNS = (
    re.compile(r"(?<![\w+])(?:\+|00)91[\s\-]?[6-9]\d{4}[\s\-]?\d{5}(?!\d)"),
    re.compile(r"(?<![\w+])\+1[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}(?!\d)"),
    re.compile(r"(?<![\w+])\+(?:[2-9]\d{0,2})[\s\-]?\d[\d\s\-]{6,13}\d(?!\d)"),
    re.compile(r"(?<![\w+\-/=])0?[6-9]\d{4}[\s\-]?\d{5}(?![\w/=])"),
)
MASKED_ACCOUNT_WITH_KEYWORD = re.compile(
    r"\b(a/c|a/c\.|ac|acct|account|card|cc|dc)(\s*(?:no\.?|number|#)?\s*[:\-]?\s*)"
    r"((?:[Xx*.]+)\d{3,6})(?!\w)",
    re.IGNORECASE,
)
MASKED_ACCOUNT_STANDALONE = re.compile(r"(?<![\w<])[Xx*]{2,}\d{3,6}(?!\w)")
ENDING_DIGITS = re.compile(r"\b(end(?:ing|s)?(?:\s+(?:with|in))?\s*[:\-]?\s*)(\d{4})(?!\d)", re.IGNORECASE)
PAN_PATTERN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])")
UPI_PATTERN = re.compile(
    r"(?<![\w.\-])[\w.\-]{2,256}@(?:upi|okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|apl|"
    r"axisbank|hdfcbank|icici|sbi|kotak|yapl|ikwik|freecharge|airtel|jio|waicici|wahdfcbank|waaxis|wasbi)(?![\w.\-])",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(r"(?<![\w.+\-])[\w.+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24}\b")


@dataclass(frozen=True)
class RedactionResult:
    """Outcome of a redaction pass."""

    redacted_text: str
    entities_found: dict[str, int] = field(default_factory=dict)
    pii_detected: bool = False


def _luhn_valid(digits: str) -> bool:
    total = 0
    for index, character in enumerate(reversed(digits)):
        value = ord(character) - 48
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _preceded_by(pattern: re.Pattern[str], text: str, start: int, window: int = 24) -> bool:
    return bool(pattern.search(text[max(0, start - window) : start]))


def redact_pii(text: str | None) -> RedactionResult:
    """Mask OTPs, PAN, Aadhaar, card/account numbers, emails, UPI IDs and phone numbers."""
    if not text:
        return RedactionResult(redacted_text=text or "", entities_found={}, pii_detected=False)

    counts: Counter[str] = Counter()
    result = text

    # 1. OTP / verification codes (only when anchored by an OTP-style keyword).
    def _otp_after(match: re.Match[str]) -> str:
        gap = match.group(1)
        prefix = match.group(0)[: match.start(2) - match.start(0)]
        if CURRENCY_TAIL.search(gap) or REFERENCE_TAIL.search(prefix):
            return match.group(0)
        counts["OTP"] += 1
        return prefix + "<OTP>"

    result = OTP_AFTER_KEYWORD.sub(_otp_after, result)

    def _otp_before(match: re.Match[str]) -> str:
        if _preceded_by(CURRENCY_TAIL, source, match.start()):
            return match.group(0)
        counts["OTP"] += 1
        return "<OTP>"

    source = result
    result = OTP_BEFORE_KEYWORD.sub(_otp_before, result)

    # 2. Aadhaar (formatted 4-4-4, never a reference number).
    def _aadhaar(match: re.Match[str]) -> str:
        if _preceded_by(REFERENCE_TAIL, source, match.start()):
            return match.group(0)
        counts["AADHAAR"] += 1
        return "<AADHAAR>"

    source = result
    result = AADHAAR_PATTERN.sub(_aadhaar, result)

    # 3. International-prefixed phone numbers (+91 / 0091 / +1 / +CC) before long-digit runs.
    def _phone(match: re.Match[str]) -> str:
        counts["PHONE"] += 1
        return "<PHONE>"

    for pattern in PHONE_PATTERNS[:3]:
        result = pattern.sub(_phone, result)

    # 4. Card / bank account numbers (12-19 digits).
    def _long_number(match: re.Match[str]) -> str:
        if _preceded_by(REFERENCE_TAIL, source, match.start()):
            return match.group(0)
        digits = re.sub(r"\D", "", match.group(0))
        label = "CARD" if 13 <= len(digits) <= 19 and _luhn_valid(digits) else "ACCOUNT"
        counts[label] += 1
        return f"<{label}>"

    source = result
    result = LONG_NUMBER_PATTERN.sub(_long_number, result)

    # 5. Domestic 10-digit mobile numbers.
    result = PHONE_PATTERNS[3].sub(_phone, result)

    # 6. Masked accounts / cards (A/C X1234, XXXX1234, card ending 4421).
    def _masked_keyword(match: re.Match[str]) -> str:
        label = "CARD" if match.group(1).lower() in {"card", "cc", "dc"} else "ACCOUNT"
        counts[label] += 1
        return f"{match.group(1)}{match.group(2)}<{label}>"

    result = MASKED_ACCOUNT_WITH_KEYWORD.sub(_masked_keyword, result)

    def _masked_standalone(match: re.Match[str]) -> str:
        counts["ACCOUNT"] += 1
        return "<ACCOUNT>"

    result = MASKED_ACCOUNT_STANDALONE.sub(_masked_standalone, result)

    def _ending(match: re.Match[str]) -> str:
        context = source[max(0, match.start() - 30) : match.start()].lower()
        label = "CARD" if "card" in context else "ACCOUNT"
        counts[label] += 1
        return f"{match.group(1)}<{label}>"

    source = result
    result = ENDING_DIGITS.sub(_ending, result)

    # 7. PAN.
    def _pan(match: re.Match[str]) -> str:
        counts["PAN"] += 1
        return "<PAN>"

    result = PAN_PATTERN.sub(_pan, result)

    # 8. UPI IDs (before email so handles like name@okaxis are not treated as email).
    def _upi(match: re.Match[str]) -> str:
        counts["UPI_ID"] += 1
        return "<UPI_ID>"

    result = UPI_PATTERN.sub(_upi, result)

    # 9. Email addresses.
    def _email(match: re.Match[str]) -> str:
        counts["EMAIL"] += 1
        return "<EMAIL>"

    result = EMAIL_PATTERN.sub(_email, result)

    entities = dict(sorted(counts.items()))
    return RedactionResult(redacted_text=result, entities_found=entities, pii_detected=bool(entities))
