"""Pure feature functions used by the Spark batch pipeline."""

from __future__ import annotations

import re
import unicodedata


URL_PATTERN = re.compile(r"(?:https?://|www\.|\b(?:bit\.ly|tinyurl\.com|rb\.gy)/)\S+", re.IGNORECASE)
SHORTENED_URL_PATTERN = re.compile(r"\b(?:https?://)?(?:bit\.ly|tinyurl\.com|rb\.gy)/", re.IGNORECASE)
URGENCY_KEYWORDS = frozenset({"urgent", "immediately", "hurry", "expire", "expired", "blocked", "suspend", "verify"})
WORD_PATTERN = re.compile(r"\b[\w]+\b", re.UNICODE)
OTP_REQUEST_PATTERN = re.compile(
    r"\b(?:share|send|provide|enter|verify|confirm)\b.{0,40}\b(?:otp|pin|cvv)\b|"
    r"\b(?:otp|pin|cvv)\b.{0,40}\b(?:share|send|provide|enter|verify|confirm)\b",
    re.IGNORECASE,
)
# Protective phrasing ("Do not share OTP with anyone", "Bank will never ask you to share your PIN")
# is neutralized before solicitation matching so that warnings are not mistaken for requests.
NEGATED_DISCLOSURE_PATTERN = re.compile(
    r"\b(?:(?:please\s+)?do\s+not|don'?t|dont|never|not|no\s+one\s+should|nobody\s+should)\s+"
    r"(?:to\s+)?(?:ever\s+)?(?:share|send|provide|disclose|reveal|give|tell|enter|confirm|verify)\b|"
    r"\b(?:never|not|don'?t|dont|won'?t|will\s+not)\s+(?:ever\s+)?(?:ask|call|request|contact)s?\b"
    r"[^.!?\n]{0,30}?\b(?:to\s+)?(?:share|send|provide|disclose|reveal|give|tell|enter|confirm|verify)\b",
    re.IGNORECASE,
)
CURRENCY_AMOUNT_PATTERN = re.compile(r"(?:₹|\$|\b(?:rs\.?|inr|usd))\s*\d[\d,]*(?:\.\d{1,2})?", re.IGNORECASE)
DLT_SENDER_PATTERN = re.compile(r"^[A-Z]{2}-[A-Z]{4,}:")
NUMERIC_SENDER_PATTERN = re.compile(r"^\+?\d{5,}:")


def _text(value: str | None) -> str:
    return value or ""


def clean_text(value: str | None) -> str:
    """Lowercase and whitespace-normalize text for FastText."""
    return " ".join(unicodedata.normalize("NFKC", _text(value)).lower().split())


def has_url(value: str | None) -> bool:
    """Return whether the message contains a URL-like string."""
    return bool(URL_PATTERN.search(_text(value)))


def url_is_shortened(value: str | None) -> bool:
    """Return whether a message contains a supported shortened URL domain."""
    return bool(SHORTENED_URL_PATTERN.search(_text(value)))


def num_urls(value: str | None) -> int:
    """Count URL-like strings in a message."""
    return len(URL_PATTERN.findall(_text(value)))


def urgency_score(value: str | None) -> float:
    """Count distinct configured urgency keywords in a message."""
    words = set(WORD_PATTERN.findall(clean_text(value)))
    return float(len(words & URGENCY_KEYWORDS))


def has_otp_request(value: str | None) -> bool:
    """Detect a request to share or enter an OTP, PIN, or CVV.

    Negated protective phrasing such as "do not share" or "never disclose" is ignored, so a
    legitimate warning ("Do not share OTP with anyone") does not count as a solicitation.
    """
    text = NEGATED_DISCLOSURE_PATTERN.sub(" ", _text(value))
    return bool(OTP_REQUEST_PATTERN.search(text))


def has_currency_amount(value: str | None) -> bool:
    """Detect a currency-denominated amount."""
    return bool(CURRENCY_AMOUNT_PATTERN.search(_text(value)))


def sender_id_pattern(value: str | None) -> str:
    """Classify an embedded leading sender prefix into the PRD categories."""
    text = _text(value)
    if DLT_SENDER_PATTERN.match(text):
        return "alphanumeric_dlt"
    if NUMERIC_SENDER_PATTERN.match(text):
        return "numeric"
    return "unknown"


def message_length(value: str | None) -> int:
    """Return the number of characters in the original message."""
    return len(_text(value))


def special_char_ratio(value: str | None) -> float:
    """Return the fraction of non-alphanumeric, non-whitespace characters."""
    text = _text(value)
    if not text:
        return 0.0
    return sum(not character.isalnum() and not character.isspace() for character in text) / len(text)
