"""Zero-network, sub-millisecond threat intelligence for SMS messages.

The module layers four deterministic analyzers on top of the raw message:

* :func:`normalize_adversarial_text` - strips invisible characters, folds homoglyphs, decodes
  leetspeak and collapses spaced-out tokens so that evasive spellings (``URG3NT``,
  ``H D F C``, Cyrillic ``Ѕ``) can be matched by downstream rules.
* :func:`analyze_urls` - extracts URLs/bare domains and flags shorteners, abusive TLDs, IP
  literals, punycode, off-platform lures and brand impersonation.
* :func:`analyze_sender` - parses TRAI DLT headers / numeric senders, verifies them against a
  trusted list and detects lookalike (spoofed) headers and brand/sender mismatches.
* :func:`analyze_message_threats` - runs all analyzers plus scam-pattern rules and emits
  transparent :class:`ThreatSignal` objects, a scam category and a bounded risk shift.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import unquote

import idna

from cipher.features import NEGATED_DISCLOSURE_PATTERN, has_otp_request
from cipher.links import (
    FINDINGS,
    URL_PATTERN,
    Address,
    LinkCheck,
    parse_address,
    summarize,
)

__all__ = [
    "BRAND_OFFICIAL_DOMAINS",
    "TRUSTED_DLT_HEADERS",
    "NormalizationResult",
    "SenderAnalysis",
    "ThreatAnalysis",
    "ThreatSignal",
    "UrlAnalysis",
    "analyze_message_threats",
    "analyze_sender",
    "analyze_urls",
    "levenshtein",
    "normalize_adversarial_text",
]

SEVERITIES = ("critical", "high", "medium", "low", "safe")
SCAM_CATEGORIES = (
    "kyc_banking_phishing",
    "upi_payment_fraud",
    "otp_credential_theft",
    "delivery_customs_smishing",
    "job_task_scam",
    "lottery_prize_scam",
    "impersonation_extortion",
    "promotional_spam",
    "legit_transactional_otp",
    "legit_general",
)

# ---------------------------------------------------------------------------
# Adversarial normalization
# ---------------------------------------------------------------------------

ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u200e\u200f")
_ZERO_WIDTH_TRANSLATION = {ord(character): None for character in ZERO_WIDTH_CHARS}

HOMOGLYPHS: dict[str, str] = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S", "Ԁ": "D",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t",
    "υ": "u", "χ": "x", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}
_HOMOGLYPH_TRANSLATION = str.maketrans(HOMOGLYPHS)

LEET_MAP = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
_LEET_TRANSLATION = str.maketrans(LEET_MAP)
_LEET_TRANSLATION_L = str.maketrans({**LEET_MAP, "1": "l"})

# Words commonly obfuscated in scam SMS; used to accept leet decodings that are otherwise ambiguous.
LEET_VOCABULARY = frozenset(
    {
        "urgent", "your", "verify", "blocked", "block", "account", "bank", "update", "suspended",
        "otp", "pin", "click", "link", "prize", "winner", "free", "cash", "cashback", "reward",
        "claim", "login", "password", "secure", "security", "alert", "paytm", "sbi", "hdfc",
        "icici", "amazon", "refund", "lottery", "offer", "payment", "parcel", "delivery", "expire",
        "expired", "immediately", "now", "today", "card", "credit", "debit", "upi", "aadhaar",
        "pan", "won", "money", "loan", "closed", "deactivated", "limited", "details", "customer",
        "dear", "call", "contact", "kyc", "paypal", "apple", "police", "arrest", "sim", "gift",
    }
)

_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9@$]+")
_SPACED_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])(?:[A-Z0-9][ .\-*_]){2,}[A-Z0-9](?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])(?:[a-z][ .\-*_]){3,}[a-z](?![A-Za-z0-9])"),
)
_FULLWIDTH_RANGE = range(0xFF01, 0xFF5F)


@dataclass(frozen=True)
class NormalizationResult:
    normalized_text: str
    deobfuscated_text: str
    obfuscation_score: float
    techniques: list[str] = field(default_factory=list)


def _decode_leet(token: str) -> str | None:
    if not any(character in LEET_MAP for character in token):
        return None
    letters = sum(character.isalpha() for character in token)
    if not letters:
        return None
    lowered = token.lower()
    candidate = lowered.translate(_LEET_TRANSLATION)
    if candidate in LEET_VOCABULARY:
        return candidate
    alternative = lowered.translate(_LEET_TRANSLATION_L)
    if alternative in LEET_VOCABULARY:
        return alternative
    if "@" in token or "$" in token:
        return None
    digits = len(token) - letters
    if letters < 3 or letters <= 2 * digits:
        return None
    if token[0].isalpha() and token[-1].isalpha():
        return candidate
    return None


def normalize_adversarial_text(text: str | None) -> NormalizationResult:
    """Undo common SMS evasion tricks and score how obfuscated the message is."""
    raw = text or ""
    if not raw:
        return NormalizationResult("", "", 0.0, [])

    techniques: list[str] = []
    score = 0.0

    zero_width_count = sum(character in ZERO_WIDTH_CHARS for character in raw)
    stripped = raw.translate(_ZERO_WIDTH_TRANSLATION) if zero_width_count else raw
    if zero_width_count:
        techniques.append("zero_width_chars")
        score += min(0.4, 0.25 + 0.05 * zero_width_count)

    fullwidth_count = sum(ord(character) in _FULLWIDTH_RANGE for character in stripped)
    normalized = unicodedata.normalize("NFKC", stripped)

    homoglyph_count = fullwidth_count
    if any(character in HOMOGLYPHS for character in normalized):
        parts: list[str] = []
        last = 0
        for match in re.finditer(r"\S+", normalized):
            token = match.group(0)
            if any(character in HOMOGLYPHS for character in token):
                folded = token.translate(_HOMOGLYPH_TRANSLATION)
                if folded.isascii():
                    homoglyph_count += sum(character in HOMOGLYPHS for character in token)
                    parts.append(normalized[last : match.start()])
                    parts.append(folded)
                    last = match.end()
        parts.append(normalized[last:])
        normalized = "".join(parts)
    if homoglyph_count:
        techniques.append("homoglyph_substitution")
        score += min(0.45, 0.3 + 0.05 * homoglyph_count)

    collapsed = normalized
    spaced_count = 0
    for pattern in _SPACED_PATTERNS:
        def _collapse(match: re.Match[str]) -> str:
            nonlocal spaced_count
            joined = re.sub(r"[ .\-*_]", "", match.group(0))
            if sum(character.isalpha() for character in joined) < 2:
                return match.group(0)
            spaced_count += 1
            return joined

        collapsed = pattern.sub(_collapse, collapsed)

    leet_count = 0

    def _leet(match: re.Match[str]) -> str:
        nonlocal leet_count
        decoded = _decode_leet(match.group(0))
        if decoded is None:
            return match.group(0)
        leet_count += 1
        return decoded

    deobfuscated = _TOKEN_PATTERN.sub(_leet, collapsed)
    deobfuscated = " ".join(deobfuscated.lower().split())

    if leet_count:
        techniques.append("leetspeak_evasion")
        score += min(0.4, 0.05 + 0.12 * leet_count)
    if spaced_count:
        techniques.append("spaced_evasion")
        score += min(0.35, 0.2 + 0.075 * (spaced_count - 1))

    return NormalizationResult(
        normalized_text=normalized,
        deobfuscated_text=deobfuscated,
        obfuscation_score=round(min(1.0, score), 3),
        techniques=techniques,
    )


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "shorturl.at", "is.gd", "rebrand.ly",
        "ow.ly", "t.co", "tiny.cc", "goo.gl", "s.id", "v.gd", "t.ly", "shorte.st", "bitly.com", "amzn.to", "amzn.in", "fkrt.it", "maps.app.goo.gl",
    }
)
OFF_PLATFORM_LURE_HOSTS = frozenset(
    {"wa.me", "chat.whatsapp.com", "api.whatsapp.com", "t.me", "telegram.me", "telegram.dog"}
)
SUSPICIOUS_TLDS = frozenset(
    {
        "top", "xyz", "cc", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "icu", "online",
        "site", "work", "vip", "club", "info", "live",
    }
)
COMMON_TLDS = frozenset(
    {
        "com", "in", "net", "org", "co", "io", "me", "app", "gov", "edu", "uk", "us", "ly", "gy",
        "at", "gd", "ai", "biz", "link", "shop", "store", "today", "bank", "sbi", "to", "it",
        "de", "id", "dog", "pro", "tech", "dev", "gg", "page", "cloud", "example", "test",
    }
)
MULTI_PART_SUFFIXES = frozenset(
    {
        "co.in", "gov.in", "org.in", "net.in", "ac.in", "nic.in", "res.in", "firm.in", "gen.in",
        "ind.in", "bank.in", "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "co.jp", "com.br",
    }
)

BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    "sbi": frozenset({"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "yonosbi.com", "sbi.bank.in"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com", "hdfcbank.net", "hdfclife.com", "hdfcsec.com", "hdfcergo.com", "hdfc.bank.in"}),
    "icici": frozenset({"icicibank.com", "icicidirect.com", "icicilombard.com", "iciciprulife.com", "icici.bank.in"}),
    "axis": frozenset({"axisbank.com", "axisbank.co.in", "axis.bank.in"}),
    "kotak": frozenset({"kotak.com", "kotakbank.com", "kotak.bank.in"}),
    "paytm": frozenset({"paytm.com", "paytm.me", "paytmbank.com", "paytmmoney.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "gpay": frozenset({"google.com", "g.co", "goo.gl"}),
    "npci": frozenset({"npci.org.in", "bhimupi.org.in"}),
    "upi": frozenset({"npci.org.in", "bhimupi.org.in"}),
    "indiapost": frozenset({"indiapost.gov.in", "ippbonline.com", "ippbonline.bank.in"}),
    "fedex": frozenset({"fedex.com"}),
    "dhl": frozenset({"dhl.com", "dhl.co.in", "dhl.de"}),
    "bluedart": frozenset({"bluedart.com"}),
    "amazon": frozenset({"amazon.in", "amazon.com", "amzn.in", "amzn.to", "amazon.co.uk", "amazonpay.in"}),
    "flipkart": frozenset({"flipkart.com", "fkrt.it"}),
    "trai": frozenset({"trai.gov.in"}),
    "uidai": frozenset({"uidai.gov.in"}),
    "aadhaar": frozenset({"uidai.gov.in"}),
    "epfo": frozenset({"epfindia.gov.in", "epfo.gov.in"}),
    "incometax": frozenset({"incometax.gov.in", "incometaxindia.gov.in"}),
    "paypal": frozenset({"paypal.com", "paypal.me"}),
    "apple": frozenset({"apple.com", "icloud.com", "apple.co"}),
    "usps": frozenset({"usps.com", "usps.gov"}),
    "irs": frozenset({"irs.gov"}),
    "chase": frozenset({"chase.com", "jpmorganchase.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "microsoftonline.com", "office.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com", "wa.me"}),
    "facebook": frozenset({"facebook.com", "fb.com"}),
    "telegram": frozenset({"telegram.org", "t.me", "telegram.me"}),
    "netflix": frozenset({"netflix.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "github": frozenset({"github.com"}),

}
ALL_OFFICIAL_DOMAINS = frozenset(domain for domains in BRAND_OFFICIAL_DOMAINS.values() for domain in domains)

BRAND_DOMAIN_KEYWORDS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi", "yonosbi", "onlinesbi"),
    "hdfc": ("hdfc",),
    "icici": ("icici",),
    "axis": ("axisbank", "axis"),
    "kotak": ("kotak",),
    "paytm": ("paytm",),
    "phonepe": ("phonepe",),
    "gpay": ("gpay", "googlepay"),
    "npci": ("npci", "bhim"),
    "upi": ("upi",),
    "indiapost": ("indiapost", "ippb"),
    "fedex": ("fedex",),
    "dhl": ("dhl",),
    "bluedart": ("bluedart",),
    "amazon": ("amazon", "amzn"),
    "flipkart": ("flipkart",),
    "trai": ("trai",),
    "uidai": ("uidai",),
    "aadhaar": ("aadhaar", "aadhar"),
    "epfo": ("epfo",),
    "incometax": ("incometax",),
    "paypal": ("paypal",),
    "apple": ("apple", "icloud"),
    "usps": ("usps",),
    "irs": ("irs",),
    "chase": ("chase",),
    "microsoft": ("microsoft",),
    "instagram": ("instagram",),
    "whatsapp": ("whatsapp",),
    "facebook": ("facebook",),
    "telegram": ("telegram",),
    "netflix": ("netflix",),
    "linkedin": ("linkedin",),
}
# Brands whose keyword may appear glued to other words inside a domain label (``mysbi``, ``hdfcbank-kyc``).
_AFFIX_BRANDS = frozenset(
    {
        "sbi", "hdfc", "icici", "kotak", "paytm", "phonepe", "gpay", "npci", "indiapost", "fedex",
        "bluedart", "amazon", "flipkart", "uidai", "aadhaar", "epfo", "incometax", "paypal", "usps",
    }
)
_SUBSTRING_BRANDS = frozenset({"paytm", "phonepe", "indiapost", "flipkart", "amazon", "paypal", "incometax", "aadhaar", "bluedart", "icici", "hdfc"})

BRAND_TEXT_PATTERNS: dict[str, re.Pattern[str]] = {
    brand: re.compile(pattern, re.IGNORECASE)
    for brand, pattern in {
        "sbi": r"\b(?:sbi|state\s+bank\s+of\s+india|yono)\b",
        "hdfc": r"\bhdfc\b",
        "icici": r"\bicici\b",
        "axis": r"\baxis\s*bank\b",
        "kotak": r"\bkotak\b",
        "paytm": r"\bpaytm\b",
        "phonepe": r"\bphone\s?pe\b",
        "gpay": r"\b(?:gpay|google\s+pay)\b",
        "npci": r"\b(?:npci|bhim)\b",
        "indiapost": r"\b(?:india\s?post|ippb)\b",
        "fedex": r"\bfed\s?ex\b",
        "dhl": r"\bdhl\b",
        "bluedart": r"\bblue\s?dart\b",
        "amazon": r"\bamazon\b",
        "flipkart": r"\bflipkart\b",
        "trai": r"\btrai\b",
        "uidai": r"\buidai\b",
        "aadhaar": r"\baadha+r\b",
        "epfo": r"\bepfo\b",
        "incometax": r"\bincome[\s-]?tax\b",
        "paypal": r"\bpay\s?pal\b",
        "apple": r"\bapple\s+(?:id|pay|store|support|account|icloud)\b|\bicloud\b",
        "usps": r"\busps\b",
        "irs": r"\birs\b",
        "chase": r"\bchase\s+(?:bank|account|card|alert|online)\b|\bjpmorgan\b",
    }.items()
}
# Banks, payment apps, government bodies and couriers: claims that a personal number should never make.
SENSITIVE_BRANDS = frozenset(
    {
        "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "gpay", "npci", "indiapost",
        "fedex", "dhl", "bluedart", "trai", "uidai", "aadhaar", "epfo", "incometax", "paypal",
        "usps", "irs", "chase",
    }
)
BANKING_BRANDS = frozenset({"sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "gpay", "npci", "paypal", "chase"})

LEGIT_COMMERCE_DOMAINS = frozenset(
    {
        "myntra.com", "ajio.com", "swiggy.com", "zomato.com", "nykaa.com", "meesho.com",
        "bigbasket.com", "jio.com", "airtel.in", "tatacliq.com", "makemytrip.com", "irctc.co.in",
        "bookmyshow.com", "zepto.com", "blinkit.com", "dmart.in", "reliancedigital.in",
    }
)

_IPV4_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_TRAILING_PUNCTUATION = ".,;:!?)]}'\"*"


@dataclass(frozen=True)
class UrlAnalysis:
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    shortened_urls: list[str] = field(default_factory=list)
    suspicious_tld_domains: list[str] = field(default_factory=list)
    ip_literal_urls: list[str] = field(default_factory=list)
    punycode_domains: list[str] = field(default_factory=list)
    off_platform_lures: list[str] = field(default_factory=list)
    impersonated_brands: list[dict[str, str]] = field(default_factory=list)
    links: list[LinkCheck] = field(default_factory=list)
    only_links: bool = False


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1 using a compact multi-part suffix list."""
    if _IPV4_PATTERN.match(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _domain_matches(host: str, domains: set[str] | frozenset[str]) -> bool:
    if not domains:
        return False
    if host in domains:
        return True
    return any(host.endswith("." + domain) for domain in domains)


def _normalize_domain_set(domains: set[str] | None) -> set[str]:
    result = set()
    for domain in domains or ():
        candidate = domain.strip().lower().lstrip("*.").rstrip(".")
        if candidate:
            address = parse_address(candidate) if not candidate.isascii() else None
            result.add(address.host if address else candidate)
    return result


def _brands_in_host(host: str) -> list[str]:
    labels = host.split(".")
    core = labels[:-1] if len(labels) >= 2 else labels
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        core = labels[:-2]
    tokens: set[str] = set()
    for label in core:
        for token in re.split(r"[^a-z0-9]+", label):
            if not token:
                continue
            tokens.add(token)
            if any(character.isdigit() for character in token):
                tokens.add(token.translate(_LEET_TRANSLATION))
                tokens.add(token.translate(_LEET_TRANSLATION_L))
    found: list[str] = []
    for brand, keywords in BRAND_DOMAIN_KEYWORDS.items():
        for keyword in keywords:
            if keyword in tokens:
                found.append(brand)
                break
            if brand in _AFFIX_BRANDS and any(t.startswith(keyword) or t.endswith(keyword) for t in tokens):
                found.append(brand)
                break
            if brand in _SUBSTRING_BRANDS and any(keyword in t for t in tokens):
                found.append(brand)
                break
    return found


def claimed_brands(text: str) -> list[str]:
    """Return brands explicitly named in the message text (bank, govt, courier, payment, commerce)."""
    if not text:
        return []
    return [brand for brand, pattern in BRAND_TEXT_PATTERNS.items() if pattern.search(text)]


# Restrict lookalike matching to distinctive names. Folding arbitrary short
# labels makes unrelated sites look like banks.
_VISUAL_MAP = str.maketrans({"i": "l", "1": "l", "0": "o", "5": "s"})


def _visual_key(label: str) -> str:
    return label.lower().translate(_HOMOGLYPH_TRANSLATION).translate(_VISUAL_MAP).replace("rn", "m")


_KNOWN_NAMES = {
    domain.split(".")[0] for domain in ALL_OFFICIAL_DOMAINS if len(domain.split(".")[0]) >= 5
}
_VISUAL_NAMES = {_visual_key(name) for name in _KNOWN_NAMES}
_LOGIN_LURE = re.compile(
    r"(?:secure|verify|update|confirm|recover|validate)[-.\d]*(?:log-?in|account|kyc|payment|wallet|password)"
    r"|(?:account|kyc|payment|wallet|password)[-.\d]*(?:verify|update|confirm|recovery|validation)"
)


def _link_flags(
    address: Address, allow: set[str], block: set[str], phishing_urls: frozenset[tuple],
    claims: list[str], *, nested: bool = False,
) -> tuple[set[str], list[dict[str, str]]]:
    host = address.host
    flags: set[str] = set()
    impersonated = []
    if address.key in phishing_urls:
        flags.add("url_feed_match")
    if _domain_matches(host, block):
        flags.add("blocklisted_domain")
    if address.userinfo:
        flags.add("url_userinfo")
    if address.ip:
        flags.add("url_ip_literal")
    if _domain_matches(host, SHORTENER_DOMAINS):
        flags.add("url_shortened")
    if host in OFF_PLATFORM_LURE_HOSTS:
        flags.add("off_platform_lure")
    path = unquote(address.path).lower()
    if path.endswith((".exe", ".apk", ".msi", ".scr", ".bat", ".ps1")):
        flags.add("url_download")
    if address.plain_http and re.search(r"(?:^|/)(?:log-?in|sign-?in|pay|payment|checkout|password|verify|kyc)\b", path):
        flags.add("url_sensitive_http")

    if not address.ip and not _domain_matches(host, allow):
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            flags.add("url_suspicious_tld")
        if not _domain_matches(host, ALL_OFFICIAL_DOMAINS | LEGIT_COMMERCE_DOMAINS):
            unicode_host = idna.decode(host)
            if unicode_host != host:
                flags.add("url_punycode")
            if _LOGIN_LURE.search(host):
                flags.add("url_login_lure")
            if any(label not in _KNOWN_NAMES and _visual_key(label) in _VISUAL_NAMES
                   for label in re.split(r"[.-]", unicode_host)):
                flags.add("url_lookalike")
            brands = _brands_in_host(host)
            if not brands:
                # An intact brand domain in a subdomain does not own the actual host.
                brands = [
                    brand for brand, official in BRAND_OFFICIAL_DOMAINS.items()
                    if any(f".{name}." in f".{host}." for name in official)
                ]
            if brands:
                flags.add("brand_impersonation_domain")
            elif claims:
                flags.add("brand_claim_untrusted_link")
            for brand in brands or claims:
                impersonated.append({
                    "brand": brand, "domain": host, "source": "domain" if brands else "text_claim",
                })

    # Inspect explicit redirect targets one level deep. Do not follow a redirect.
    if not nested:
        for target in address.redirects():
            if target is None:
                flags.add("url_redirect")
                continue
            nested_flags, _ = _link_flags(target, allow, block, phishing_urls, [], nested=True)
            if any(FINDINGS[key].severity == "critical" for key in nested_flags):
                flags.add("url_dangerous_redirect")
            elif target.host != host or nested_flags:
                flags.add("url_redirect")
    return flags, impersonated


def _prepare_links(text: str) -> str:
    text = text.translate(_ZERO_WIDTH_TRANSLATION).replace("[.]", ".").replace("(.)", ".")
    return re.sub(r"\bhxxp(s?)://", r"http\1://", text, flags=re.IGNORECASE)


def analyze_urls(
    text: str | None,
    allowlist_domains: set[str] | None = None,
    blocklist_domains: set[str] | None = None,
    *,
    claim_text: str | None = None,
    phishing_urls: frozenset[tuple] = frozenset(),
    standalone: bool = False,
) -> UrlAnalysis:
    """Check each link independently, retaining the original message order."""
    raw = _prepare_links(text or "").strip()
    if not raw or "." not in raw and "://" not in raw:
        return UrlAnalysis()
    allow = _normalize_domain_set(allowlist_domains)
    block = _normalize_domain_set(blocklist_domains)
    # Do not let a brand in a query string or another URL implicate unrelated links.
    prose = URL_PATTERN.sub(" ", raw)
    claims = claimed_brands(prose)
    if claim_text:
        extra = claimed_brands(URL_PATTERN.sub(" ", claim_text))
        claims.extend(brand for brand in extra if brand not in claims)

    urls, domains, shortened, suspicious, ip_literals, punycode, lures = [], [], [], [], [], [], []
    impersonated: list[dict[str, str]] = []
    checks: list[LinkCheck] = []
    candidates = [raw] if standalone else [m.group() for m in URL_PATTERN.finditer(raw)]
    for candidate in candidates:
        url = candidate if standalone else candidate.rstrip(_TRAILING_PUNCTUATION)
        if candidate.endswith("]") and "[" in candidate:
            url = candidate
        explicit = url.lower().startswith(("http://", "https://", "www."))
        address = parse_address(url)
        if not address:
            if explicit and not standalone:
                urls.append(url)
                checks.append(summarize("", {"url_invalid"}))
            continue
        host = address.host
        tld = host.rsplit(".", 1)[-1]
        if not (standalone or explicit or address.ip or raw == candidate or "/" in url
                or tld in COMMON_TLDS or tld in SUSPICIOUS_TLDS or host in SHORTENER_DOMAINS
                or host in OFF_PLATFORM_LURE_HOSTS or _domain_matches(host, block)):
            continue
        flags, brands = _link_flags(address, allow, block, phishing_urls, claims)
        checks.append(summarize(host, flags))
        urls.append(url)
        if host not in domains:
            domains.append(host)
        if "url_shortened" in flags:
            shortened.append(url)
        if "url_suspicious_tld" in flags and host not in suspicious:
            suspicious.append(host)
        if "url_ip_literal" in flags:
            ip_literals.append(url)
        if "url_punycode" in flags and host not in punycode:
            punycode.append(host)
        if "off_platform_lure" in flags:
            lures.append(url)
        impersonated.extend(item for item in brands if item not in impersonated)

    return UrlAnalysis(
        urls=urls, domains=domains, shortened_urls=shortened, suspicious_tld_domains=suspicious,
        ip_literal_urls=ip_literals, punycode_domains=punycode, off_platform_lures=lures,
        impersonated_brands=impersonated, links=checks,
        only_links=bool(checks) and (standalone or not prose.strip(" \t\r\n,;:!?()[]<>.")),
    )


# ---------------------------------------------------------------------------
# Sender analysis
# ---------------------------------------------------------------------------

TRUSTED_DLT_HEADERS: dict[str, str] = {
    "HDFCBK": "hdfc", "HDFCBN": "hdfc", "HDFCSL": "hdfc",
    "SBIBNK": "sbi", "SBIINB": "sbi", "SBIUPI": "sbi", "ATMSBI": "sbi", "CBSSBI": "sbi",
    "SBICRD": "sbi", "SBIPSG": "sbi", "SBYONO": "sbi",
    "ICICIB": "icici", "ICICIT": "icici", "ICICIO": "icici",
    "AXISBK": "axis", "AXISMR": "axis",
    "KOTAKB": "kotak", "KOTAKM": "kotak",
    "PNBSMS": "pnb", "BOIIND": "boi", "CANBNK": "canara", "UNIONB": "union", "IDFCFB": "idfc",
    "YESBNK": "yes", "INDUSB": "indusind", "BOBTXN": "bob",
    "PAYTMB": "paytm", "IPAYTM": "paytm", "PHONPE": "phonepe", "GOOGLE": "gpay",
    "AMAZON": "amazon", "AMAZIN": "amazon", "FLPKRT": "flipkart",
    "INDPST": "indiapost", "BLUDRT": "bluedart", "EPFOHO": "epfo", "ITDEFL": "incometax",
    "AIRTEL": "airtel",
}
_HEADER_BRAND_HINTS: dict[str, tuple[str, ...]] = {
    "sbi": ("SBI",), "hdfc": ("HDFC",), "icici": ("ICICI", "ICIC"), "axis": ("AXIS",),
    "kotak": ("KOTAK", "KMB"), "paytm": ("PAYTM", "PYTM"), "phonepe": ("PHONPE", "PHONEPE", "PHPE"),
    "gpay": ("GOOGLE", "GPAY"), "npci": ("NPCI", "BHIM"), "indiapost": ("INDPST", "IPOST", "POST", "IPPB"),
    "fedex": ("FEDEX", "FDX"), "dhl": ("DHL",), "bluedart": ("BLUDRT", "BDART", "BLUEDT"),
    "trai": ("TRAI",), "uidai": ("UIDAI", "AADHAR"), "aadhaar": ("UIDAI", "AADHAR"),
    "epfo": ("EPFO",), "incometax": ("ITD", "CBDT", "INCMTX"), "paypal": ("PAYPAL", "PYPL"),
    "usps": ("USPS",), "irs": ("IRS",), "chase": ("CHASE",),
}
DLT_CATEGORIES = {"S": "service", "T": "transactional", "P": "promotional", "G": "government"}

_DLT_STRICT = re.compile(r"^[A-Z]{2}-([A-Z0-9]{6})(?:-([STPG]))?$")
_DLT_LOOSE = re.compile(r"^[A-Z]{2}-([A-Z0-9]{3,9})(?:-([STPG]))?$")
_EMBEDDED_SENDER = re.compile(r"^\s*([A-Z]{2}-[A-Z0-9]{3,9}(?:-[STPG])?|\+?\d[\d \-]{4,16}\d)\s*:")
_CONFUSABLE_HEADER = str.maketrans({"0": "O", "1": "I", "L": "I", "5": "S", "8": "B"})
_NUMERIC_TYPES = frozenset({"personal_number", "international_number", "numeric_unknown"})


@dataclass(frozen=True)
class SenderAnalysis:
    raw_sender: str | None
    normalized_header: str | None
    sender_type: str
    dlt_category: str | None
    is_verified_dlt: bool
    spoofed_target: str | None
    brand_mismatch: str | None


def levenshtein(left: str, right: str) -> int:
    """Classic edit distance (insert/delete/substitute = 1)."""
    if left == right:
        return 0
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, 1):
        current = [i]
        for j, right_char in enumerate(right, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (left_char != right_char)))
        previous = current
    return previous[-1]


def _classify_sender(raw: str) -> tuple[str | None, str, str | None]:
    """Return (normalized_header, sender_type, dlt_category) for a raw sender string."""
    value = raw.strip()
    compact = re.sub(r"[\s\-()]", "", value)
    if re.fullmatch(r"\+?\d{3,15}", compact):
        digits = compact.lstrip("+")
        national: str | None = None
        if (compact.startswith("+91") or len(digits) == 12) and digits.startswith("91"):
            national = digits[2:]
        elif len(digits) == 11 and digits.startswith("0"):
            national = digits[1:]
        elif len(digits) == 10 and not compact.startswith("+"):
            national = digits
        if national and len(national) == 10 and national[0] in "6789":
            return f"+91{national}", "personal_number", None
        if compact.startswith("+"):
            return compact, "international_number", None
        if len(digits) <= 8:
            return digits, "short_code", None
        return digits, "numeric_unknown", None

    upper = value.upper()
    strict = _DLT_STRICT.match(upper)
    if strict:
        return strict.group(1), "dlt_header", DLT_CATEGORIES.get(strict.group(2) or "")
    loose = _DLT_LOOSE.match(upper)
    if loose:
        return loose.group(1), "alphanumeric", DLT_CATEGORIES.get(loose.group(2) or "")
    if re.fullmatch(r"[A-Z0-9]{6}", upper):
        return upper, "dlt_header", None
    if re.fullmatch(r"[A-Z0-9]{3,11}", upper):
        return upper, "alphanumeric", None
    return None, "unknown", None


def _normalize_sender_set(senders: set[str] | None) -> set[str]:
    normalized: set[str] = set()
    for sender in senders or ():
        if not sender or not sender.strip():
            continue
        normalized.add(sender.strip().upper())
        header, _, _ = _classify_sender(sender)
        if header:
            normalized.add(header)
    return normalized


def _find_spoof_target(header: str, trusted: set[str] | frozenset[str]) -> str | None:
    folded = header.translate(_CONFUSABLE_HEADER)
    best: tuple[int, str] | None = None
    for candidate in sorted(trusted):
        if abs(len(candidate) - len(header)) > 1 or candidate == header:
            continue
        if candidate.translate(_CONFUSABLE_HEADER) == folded:
            return candidate
        distance = levenshtein(header, candidate)
        if distance <= 1 and (best is None or distance < best[0]):
            best = (distance, candidate)
    return best[1] if best else None


def analyze_sender(
    message: str | None,
    sender_id: str | None = None,
    allowlist_senders: set[str] | None = None,
    blocklist_senders: set[str] | None = None,
) -> SenderAnalysis:
    """Parse and verify the sender, detecting lookalike headers and brand/sender mismatches."""
    text = message or ""
    raw_sender = sender_id.strip() if sender_id and sender_id.strip() else None
    if raw_sender is None:
        embedded = _EMBEDDED_SENDER.match(text)
        if embedded:
            raw_sender = embedded.group(1).strip()

    if raw_sender is None:
        return SenderAnalysis(None, None, "unknown", None, False, None, None)

    header, sender_type, dlt_category = _classify_sender(raw_sender)
    allow = _normalize_sender_set(allowlist_senders)
    block = _normalize_sender_set(blocklist_senders)
    trusted = set(TRUSTED_DLT_HEADERS) | {entry for entry in allow if re.fullmatch(r"[A-Z0-9]{3,11}", entry)}

    blocked = raw_sender.upper() in block or (header is not None and header in block)
    verified = not blocked and header is not None and (
        header in allow or raw_sender.upper() in allow
        or (sender_type in {"dlt_header", "alphanumeric"} and header in trusted)
    )

    spoofed_target: str | None = None
    if not verified and header and sender_type in {"dlt_header", "alphanumeric"} and 4 <= len(header) <= 8:
        spoofed_target = _find_spoof_target(header, trusted)

    brand_mismatch: str | None = None
    if not verified:
        claims = [brand for brand in claimed_brands(text) if brand in SENSITIVE_BRANDS]
        if claims:
            if sender_type in _NUMERIC_TYPES or spoofed_target:
                brand_mismatch = claims[0]
            elif sender_type in {"dlt_header", "alphanumeric"} and header:
                for brand in claims:
                    hints = _HEADER_BRAND_HINTS.get(brand, (brand.upper(),))
                    if not any(hint in header for hint in hints):
                        brand_mismatch = brand
                        break

    return SenderAnalysis(
        raw_sender=raw_sender,
        normalized_header=header,
        sender_type=sender_type,
        dlt_category=dlt_category,
        is_verified_dlt=verified,
        spoofed_target=spoofed_target,
        brand_mismatch=brand_mismatch,
    )


# ---------------------------------------------------------------------------
# Scam pattern rules
# ---------------------------------------------------------------------------

def _compile_all(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)


KYC_PATTERNS = _compile_all(
    r"\b(?:kyc|e-?kyc|re-?kyc|pan(?:\s*card)?|aadha+r)\b[^.\n]{0,40}?\b(?:updat\w*|expir\w*|pending|verif\w*|link\w*|complete|incomplete|suspend\w*|block\w*|deactivat\w*|submit\w*)\b",
    r"\b(?:update|complete|verify|submit|link)\b[^.\n]{0,25}?\b(?:kyc|e-?kyc|pan(?:\s*card)?)\b",
    r"\b(?:account|a/c|acct|yono|net\s?banking|wallet|debit\s+card|credit\s+card)\b[^.\n]{0,40}?\b(?:blocked|suspended|deactivated|frozen|closed|locked|restricted|disabled|on\s+hold)\b",
)
UPI_FRAUD_PATTERNS = _compile_all(
    r"\b(?:enter|use|type|input|provide)\b[^.\n]{0,20}?\b(?:upi\s*)?m?pin\b[^.\n]{0,30}?\b(?:receive|claim|get|credit|accept|collect|redeem|avail)\w*",
    r"\b(?:receive|claim|get|redeem)\w*\b[^.\n]{0,40}?(?:cashback|refund|reward|money|amount|payment|rs\.?|₹)[^.\n]{0,40}?\b(?:upi\s*)?m?pin\b",
    r"\b(?:approve|accept)\b[^.\n]{0,20}?\bcollect\s+request\b",
    r"\bscan\b[^.\n]{0,30}?\bqr\b[^.\n]{0,30}?\b(?:receive|get|claim)\w*",
    r"\bcashback\b[^.\n]{0,60}?\b(?:upi\s*)?pin\b",
)
DELIVERY_PATTERNS = _compile_all(
    r"\b(?:parcel|package|shipment|consignment|courier|delivery)\b[^.\n]{0,40}?\b(?:on\s+hold|held|failed|unsuccessful|undeliver\w*|returned|could\s+not\s+be\s+delivered|stuck|awaiting)\b",
    r"\b(?:incomplete|incorrect|invalid|wrong|insufficient|unclear)\s+(?:delivery\s+)?(?:address|addr)\b|\b(?:update|confirm|verify)\s+(?:your\s+)?(?:delivery\s+|shipping\s+)?address\b",
    r"\bcustoms?\s+(?:fee|duty|charge|clearance|tax)\w*\b",
    r"\bre-?deliver\w*\b|\b(?:redelivery|reschedul\w*)\s+(?:fee|charge)\b",
)
JOB_PATTERNS = _compile_all(
    r"\b(?:earn|income|salary|make|profit)\w*\b[^.\n\d]{0,30}?(?:(?:rs|inr)\.?\s*)?"
    r"\d[\d,]*(?:\s*(?:-|–|to)\s*(?:rs\.?|₹)?\s*\d[\d,]*)?\s*(?:/-)?\s*"
    r"(?:daily|per\s+(?:day|hour|week|task|review|like|post)|/\s*(?:day|hr|task)|a\s+day|weekly|everyday)\b",
    r"\b(?:liking|like|subscribe|subscribing|rate|rating|review(?:ing)?)\b[^.\n]{0,20}?\b(?:youtube|yt|instagram|insta|google\s+maps?|hotels?|products?|videos?|posts?)\b",
    r"\bpart[\s-]?time\b[^.\n]{0,20}?\b(?:job|work|opportunity|income|vacancy)\b",
    r"\bwork\s+from\s+home\b|\bwfh\b",
    r"\b(?:simple|easy|online|daily)\s+tasks?\b|\btask\s+(?:based|completion)\b|\bprepaid\s+task\b",
    r"\b(?:hr|recruiter|hiring\s+manager)\b[^.\n]{0,30}?\b(?:whatsapp|telegram)\b",
)
LURE_TEXT_PATTERN = re.compile(r"\b(?:whatsapp|telegram)\b", re.IGNORECASE)
EXTORTION_PATTERNS = _compile_all(
    r"\b(?:sim|mobile\s+(?:number|service|connection)|number|connection|services?)\b[^.\n]{0,40}?\b(?:blocked|disconnected|deactivated|suspended|barred|terminated|discontinued)\b[^.\n]{0,30}?\b(?:in|within)\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)\b",
    r"\btrai\b[^.\n]{0,60}?\b(?:block|disconnect|deactivat|suspend|illegal|complaint|press|dial)\w*",
    r"\b(?:digital(?:ly)?\s+arrest\w*|arrest\s+warrant|warrant\s+against|non-?bailable)\b",
    r"\b(?:cbi|police|cyber\s*(?:crime|cell)|narcotics|ncb|enforcement\s+directorate|crime\s+branch|customs\s+officer)\b[^.\n]{0,60}?\b(?:arrest\w*|case|fir|warrant|seized|illegal|drugs|money\s+laundering|investigation|summon\w*|legal\s+action)\b",
    r"\b(?:parcel|package|shipment|courier)\b[^.\n]{0,50}?\b(?:seized|confiscated|intercepted)\b|\b(?:seized|confiscated)\b[^.\n]{0,50}?\b(?:drugs|narcotics|passports?|illegal)\b",
    r"\b(?:fed\s?ex|dhl|courier)\b[^.\n]{0,60}?\b(?:drugs|narcotics|illegal\s+items?|mdma)\b",
)
LOTTERY_PATTERNS = _compile_all(
    r"\b(?:won|win|winner|winning|selected|congratulations|congrats)\b[^\n]{0,60}?\b(?:lottery|prize|lucky\s+draw|kbc|jackpot|crore|lakh|lac|bumper|gift|iphone)\b",
    r"\b(?:kbc|kaun\s+banega\s+crorepati|lucky\s+draw|lottery|jackpot|bumper\s+prize)\b",
    r"\bclaim\s+(?:your\s+)?(?:prize|reward|gift|winnings?|lottery)\b",
)
CHANGED_PHONE = re.compile(
    r"\b(?:my (?:new|temporary) (?:mobile |phone |whatsapp )?number|"
    r"(?:lost|broke|changed) my (?:phone|number)|my phone (?:broke|is broken|was stolen))\b",
    re.IGNORECASE,
)
PAYMENT_REQUEST = re.compile(
    r"\b(?:(?:send|transfer|lend|wire) (?:me )?(?:some )?(?:money|cash|funds|rs\.?\s*\d+|[₹$£]\s*\d+|\d{3,}(?:[.,]\d+)*|\d+\s*(?:k|rupees|dollars))"
    r"|pay (?:a |my |this |the )?(?:bill|invoice|rent)|make a (?:payment|transfer))\b",
    re.IGNORECASE,
)
FORWARD_CODE = re.compile(
    r"\b(?:forward|share|send|tell)\s+(?:me\s+)?(?:your |the |that |my )?"
    r"(?:(?:whatsapp|telegram) )?(?:verification|login|security|one[- ]time|[46][- ]digit) code\b",
    re.IGNORECASE,
)
CHAT_NEGATION = re.compile(
    r"\b(?:never|do not|don['’]?t|no need to|not to)\s+(?:forward|send|share|tell|transfer|lend|wire|pay|make)\b",
    re.IGNORECASE,
)
CREDENTIAL_PATTERN = re.compile(
    r"\b(?:share|send|provide|enter|confirm|update|submit|tell)\b[^.\n]{0,30}?\b(?:password|mpin|net\s?banking\s+(?:id|password|credentials)|login\s+(?:details|credentials)|card\s+(?:details|number)|cvv|expiry\s+date)\b",
    re.IGNORECASE,
)
URGENCY_PATTERN = re.compile(
    r"\b(?:urgent\w*|immediately|asap|right\s+now|act\s+now|final\s+(?:notice|warning|reminder)|last\s+(?:chance|warning)|today\s+itself|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?|days?)|expir(?:e|es|ed|ing)\s+(?:today|tonight|soon)|before\s+midnight)\b",
    re.IGNORECASE,
)
PROMO_PATTERN = re.compile(
    r"(?:\b(?:sale|discount|shop\s+now|use\s+code|coupon|deals?|t&c|tnc|unsubscribe|opt[\s-]?out|free\s+delivery)\b|\b\d{1,2}\s*%\s*off\b|\bflat\s+(?:rs\.?\s*|₹\s*)?\d+|\bsms\s+stop\b|\bstop\s+to\s+\d+)",
    re.IGNORECASE,
)
PROTECTIVE_PATTERNS = _compile_all(
    r"\b(?:do\s+not|don'?t|dont|never|pls\s+do\s+not|please\s+do\s+not)\s+(?:ever\s+)?(?:share|disclose|reveal|give)\b",
    r"\bvalid\s+(?:for|till|upto|up\s+to)\s+\d+\s*(?:min|mins|minutes|hrs?|hours?|seconds?|secs?)\b",
    r"\bif\s+not\s+(?:done\s+by\s+|initiated\s+by\s+|made\s+by\s+)?(?:you|u)\b|\bnot\s+(?:you|u)\s*\?|\bif\s+(?:this\s+)?(?:was\s+)?not\s+(?:you|u)\b",
    r"\b(?:a/c|ac|acct|account|card)\b[^.\n]{0,40}?\b(?:debited|credited)\b|\b(?:debited|credited)\b[^.\n]{0,40}?\b(?:a/c|ac|acct|account|card)\b",
    r"\bis\s+(?:your|the)\s+(?:otp|one[\s-]?time\s+password|verification\s+code|login\s+code)\b|\b(?:otp|one[\s-]?time\s+password)\s+(?:is|for)\b",
    r"\b(?:avl\.?\s*bal|available\s+balance|avbl\s+bal)\b",
    r"\b(?:never|not)\s+(?:asks?|calls?|requests?)\b[^.\n]{0,30}?\b(?:otp|pin|cvv|password)\b",
)


@dataclass(frozen=True)
class ThreatSignal:
    id: str
    label: str
    category: str
    severity: str
    evidence: str
    score_impact: float


@dataclass(frozen=True)
class ThreatAnalysis:
    normalization: NormalizationResult
    url_analysis: UrlAnalysis
    sender_analysis: SenderAnalysis
    signals: list[ThreatSignal]
    scam_category: str
    is_protective_transactional: bool
    threat_boost: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _first_match(patterns: tuple[re.Pattern[str], ...], *texts: str) -> str | None:
    for pattern in patterns:
        for text in texts:
            match = pattern.search(text)
            if match:
                return match.group(0)
    return None


def _count_matches(patterns: tuple[re.Pattern[str], ...], *texts: str) -> tuple[int, str | None]:
    hits = 0
    evidence: str | None = None
    for pattern in patterns:
        for text in texts:
            match = pattern.search(text)
            if match:
                hits += 1
                evidence = evidence or match.group(0)
                break
    return hits, evidence


def _clip(value: str, limit: int = 80) -> str:
    value = " ".join(value.split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


_MALICIOUS_SEVERITIES = frozenset({"critical", "high"})
_MALICIOUS_IDS = frozenset({"url_shortened", "off_platform_lure"})


def analyze_message_threats(
    message: str | None,
    sender_id: str | None = None,
    allowlist_senders: set[str] | None = None,
    allowlist_domains: set[str] | None = None,
    blocklist_senders: set[str] | None = None,
    blocklist_domains: set[str] | None = None,
    phishing_urls: frozenset[tuple] = frozenset(),
) -> ThreatAnalysis:
    """Run every analyzer and rule, returning explainable signals and a bounded risk shift."""
    raw = message or ""
    normalization = normalize_adversarial_text(raw)
    normalized = normalization.normalized_text
    deobfuscated = normalization.deobfuscated_text
    texts = (normalized, deobfuscated) if deobfuscated != normalized.lower() else (normalized,)

    url_analysis = analyze_urls(
        raw, allowlist_domains, blocklist_domains, claim_text=deobfuscated, phishing_urls=phishing_urls,
    )
    sender_analysis = analyze_sender(normalized, sender_id, allowlist_senders, blocklist_senders)
    if not sender_analysis.brand_mismatch and deobfuscated != normalized.lower() and not sender_analysis.is_verified_dlt:
        deob_sender = analyze_sender(deobfuscated, sender_analysis.raw_sender, allowlist_senders, blocklist_senders)
        if deob_sender.brand_mismatch:
            sender_analysis = deob_sender

    signals: list[ThreatSignal] = []

    def add(signal_id: str, label: str, category: str, severity: str, evidence: str, impact: float) -> None:
        signals.append(ThreatSignal(signal_id, label, category, severity, _clip(evidence), round(impact, 3)))

    # Obfuscation.
    if normalization.techniques:
        severity = "high" if normalization.obfuscation_score >= 0.3 else "medium"
        add(
            "adversarial_obfuscation", "Adversarial text obfuscation", "evasion", severity,
            ", ".join(normalization.techniques), 0.1 + 0.25 * normalization.obfuscation_score,
        )

    # Sender.
    block_senders = _normalize_sender_set(blocklist_senders)
    if sender_analysis.raw_sender and (
        sender_analysis.raw_sender.upper() in block_senders
        or (sender_analysis.normalized_header or "") in block_senders
    ):
        add("blocklisted_sender", "Sender is blocklisted", "sender", "critical", sender_analysis.raw_sender, 0.6)
    if sender_analysis.spoofed_target:
        add(
            "spoofed_sender", "Lookalike of trusted DLT header", "sender", "critical",
            f"{sender_analysis.normalized_header} ~ {sender_analysis.spoofed_target}", 0.45,
        )
    if sender_analysis.brand_mismatch:
        add(
            "brand_sender_mismatch", "Brand claimed from unverified sender", "sender", "high",
            f"{sender_analysis.brand_mismatch} via {sender_analysis.sender_type} {sender_analysis.raw_sender}", 0.3,
        )

    # Count each signal once even when a forwarded message repeats the same link.
    link_evidence: dict[str, list[str]] = {}
    for check in url_analysis.links:
        for key in check.signals:
            link_evidence.setdefault(key, []).append(check.domain or "Unparseable address")
    for key, hosts in link_evidence.items():
        finding = FINDINGS[key]
        add(key, finding.reason, "url", finding.severity, ", ".join(dict.fromkeys(hosts)), finding.impact)

    # Scam patterns.
    matched_categories: list[str] = []

    upi_evidence = _first_match(UPI_FRAUD_PATTERNS, *texts)
    if upi_evidence:
        matched_categories.append("upi_payment_fraud")
        add("upi_pin_collect_fraud", "UPI PIN entry to 'receive' money", "upi_payment_fraud", "critical", upi_evidence, 0.4)

    extortion_evidence = _first_match(EXTORTION_PATTERNS, *texts)
    if extortion_evidence:
        matched_categories.append("impersonation_extortion")
        add("authority_extortion", "Police/TRAI/customs threat or disconnection", "impersonation_extortion", "critical", extortion_evidence, 0.4)

    job_hits, job_evidence = _count_matches(JOB_PATTERNS, *texts)
    has_lure = bool(url_analysis.off_platform_lures) or bool(LURE_TEXT_PATTERN.search(normalized))
    if job_evidence and (job_hits >= 2 or has_lure):
        matched_categories.append("job_task_scam")
        add("job_task_scam", "Part-time job / task earning lure", "job_task_scam", "high", job_evidence, 0.3 + 0.05 * min(job_hits, 3))

    lottery_evidence = _first_match(LOTTERY_PATTERNS, *texts)
    if lottery_evidence:
        matched_categories.append("lottery_prize_scam")
        add("lottery_prize", "Lottery / prize / reward bait", "lottery_prize_scam", "high", lottery_evidence, 0.3)

    delivery_evidence = _first_match(DELIVERY_PATTERNS, *texts)
    if delivery_evidence:
        matched_categories.append("delivery_customs_smishing")
        add("delivery_smishing", "Parcel hold / customs fee lure", "delivery_customs_smishing", "high", delivery_evidence, 0.3)

    kyc_evidence = _first_match(KYC_PATTERNS, *texts)
    if kyc_evidence:
        matched_categories.append("kyc_banking_phishing")
        add("kyc_account_phishing", "KYC / PAN / account suspension threat", "kyc_banking_phishing", "high", kyc_evidence, 0.3)

    for text in texts:
        payment = PAYMENT_REQUEST.search(CHAT_NEGATION.sub(" ", text))
        if payment and CHANGED_PHONE.search(text):
            matched_categories.append("impersonation_extortion")
            add("changed_number_payment", "New number paired with a request for money",
                "impersonation_extortion", "high", payment.group(0), 0.35)
            break

    credential_evidence: str | None = None
    for text in texts:
        if has_otp_request(text):
            credential_evidence = "OTP/PIN/CVV solicitation"
            break
        request_text = NEGATED_DISCLOSURE_PATTERN.sub(" ", CHAT_NEGATION.sub(" ", text))
        match = CREDENTIAL_PATTERN.search(request_text) or FORWARD_CODE.search(request_text)
        if match:
            credential_evidence = match.group(0)
            break
    if credential_evidence:
        matched_categories.append("otp_credential_theft")
        add("credential_harvest", "Requests OTP / PIN / credentials", "otp_credential_theft", "critical", credential_evidence, 0.35)

    urgency = URGENCY_PATTERN.search(deobfuscated) or URGENCY_PATTERN.search(normalized)
    if urgency:
        add("urgency_pressure", "Urgency / deadline pressure", "social_engineering", "medium", urgency.group(0), 0.1)

    promo = PROMO_PATTERN.search(normalized)
    if promo:
        add("promotional_marketing", "Promotional marketing language", "promotional_spam", "low", promo.group(0), 0.05)

    malicious = any(s.severity in _MALICIOUS_SEVERITIES or s.id in _MALICIOUS_IDS for s in signals)

    protective_hits, protective_evidence = _count_matches(PROTECTIVE_PATTERNS, *texts)
    is_protective = protective_hits > 0 and not malicious
    if is_protective:
        impact = -0.25 - 0.05 * (min(protective_hits, 3) - 1)
        add(
            "protective_transactional", "Legitimate OTP / transaction alert markers", "legit_transactional",
            "safe", protective_evidence or "", impact,
        )
    if sender_analysis.is_verified_dlt and not malicious:
        add("verified_sender", "Verified DLT sender", "sender", "safe", sender_analysis.normalized_header or "", -0.1)

    # Category resolution.
    priority = (
        "upi_payment_fraud",
        "impersonation_extortion",
        "job_task_scam",
        "lottery_prize_scam",
        "delivery_customs_smishing",
        "kyc_banking_phishing",
        "otp_credential_theft",
    )
    scam_category = next((category for category in priority if category in matched_categories), None)
    if scam_category is None:
        if malicious:
            brand_context = bool(url_analysis.impersonated_brands) or bool(sender_analysis.spoofed_target) or bool(
                sender_analysis.brand_mismatch
            ) or any(brand in BANKING_BRANDS for brand in claimed_brands(normalized + "\n" + deobfuscated))
            scam_category = "kyc_banking_phishing" if brand_context else "promotional_spam"
        elif is_protective:
            scam_category = "legit_transactional_otp"
        elif promo:
            scam_category = "promotional_spam"
        else:
            scam_category = "legit_general"

    threat_boost = round(max(-0.5, min(1.0, sum(signal.score_impact for signal in signals))), 4)

    return ThreatAnalysis(
        normalization=normalization,
        url_analysis=url_analysis,
        sender_analysis=sender_analysis,
        signals=signals,
        scam_category=scam_category,
        is_protective_transactional=is_protective,
        threat_boost=threat_boost,
    )
