"""Local URL parsing and evidence. Never resolve, visit, or expand a submitted link."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, unquote, urlsplit

import idna

# Unicode labels are parsed before folding confusable letters in the SMS classifier.
URL_PATTERN = re.compile(
    r"""(?:https?://|www\.)[^\s<>"']+"""
    r"|(?<![@\w./-])(?:[^\W_][\w-]{0,62}\.)+(?:xn--[\w-]+|[^\W\d_]{2,63}|\d{1,3})"
    r"""(?![\w-])(?::\d+)?(?:[/?#][^\s<>"']*)?""",
    re.IGNORECASE,
)
REDIRECT_KEYS = frozenset(
    {
        "redirect",
        "redirect_url",
        "redirect_uri",
        "redirecturl",
        "url",
        "u",
        "next",
        "continue",
        "target",
        "destination",
        "dest",
        "link",
        "return",
        "returnurl",
        "return_url",
        "goto",
        "to",
    }
)
LinkVerdict = Literal["LIKELY_SCAM", "SUSPICIOUS", "UNKNOWN", "NO_OBVIOUS_RISK"]


@dataclass(frozen=True)
class Finding:
    reason: str
    severity: str
    impact: float


# One vocabulary for message-level signals and per-link explanations.
FINDINGS = {
    "url_feed_match": Finding(
        "This address matches a reported phishing URL in Cipher's local list.", "critical", 0.8
    ),
    "blocklisted_domain": Finding("The domain is on Cipher's blocklist.", "critical", 0.6),
    "brand_impersonation_domain": Finding(
        "The address uses a brand name on an unofficial domain.", "critical", 0.45
    ),
    "url_lookalike": Finding(
        "The spelling imitates a known domain using similar-looking characters.", "critical", 0.45
    ),
    "url_userinfo": Finding(
        "Text before the @ sign disguises the actual destination.", "critical", 0.45
    ),
    "url_dangerous_redirect": Finding(
        "A redirect parameter points to a high-risk address.", "critical", 0.5
    ),
    "brand_claim_untrusted_link": Finding(
        "The link doesn't match the organization named in the message.", "high", 0.3
    ),
    "url_suspicious_tld": Finding("The domain ending is often used in scam links.", "high", 0.25),
    "url_ip_literal": Finding("The link uses a numeric IP address instead of a domain.", "high", 0.3),
    "url_redirect": Finding(
        "A redirect parameter names another host. The final destination is unverified.", "medium", 0.16
    ),
    "url_login_lure": Finding(
        "The domain combines account or payment prompts with security wording.", "high", 0.28
    ),
    "url_download": Finding("The address points to an app installer or executable file.", "high", 0.3),
    "url_sensitive_http": Finding("The link uses plain HTTP for a login or payment page.", "high", 0.3),
    "url_punycode": Finding(
        "The domain uses international characters. Check the spelling carefully.", "medium", 0.1
    ),
    "url_shortened": Finding(
        "A short link hides its destination. Ask for the full address.", "medium", 0.15
    ),
    "off_platform_lure": Finding(
        "This opens another chat. Cipher cannot verify the account.", "medium", 0.15
    ),
    "url_invalid": Finding("Cipher couldn't reliably read this web address.", "medium", 0.15),
}


@dataclass(frozen=True)
class LinkCheck:
    domain: str
    verdict: LinkVerdict
    reasons: list[str]
    signals: list[str]


def summarize(domain: str, flags: set[str]) -> LinkCheck:
    signals = [key for key in FINDINGS if key in flags]
    verdict: LinkVerdict
    if any(FINDINGS[key].severity == "critical" for key in signals):
        verdict = "LIKELY_SCAM"
    elif flags - {"url_shortened", "off_platform_lure", "url_invalid"}:
        verdict = "SUSPICIOUS"
    elif flags:
        verdict = "UNKNOWN"
    else:
        verdict = "NO_OBVIOUS_RISK"
    reasons = [FINDINGS[key].reason for key in signals] or ["No obvious warning signs in the address."]
    return LinkCheck(domain, verdict, reasons, signals)


@dataclass(frozen=True)
class Address:
    host: str
    path: str
    query: str
    port: int | None
    userinfo: bool
    plain_http: bool
    ip: bool

    @property
    def key(self) -> tuple:
        return self.host, self.port, self.path, self.query

    def redirects(self):
        for name, value in parse_qsl(self.query):
            if name.lower() not in REDIRECT_KEYS:
                continue
            candidate = unquote(value) if "%" in value and "/" not in value else value
            if candidate.startswith("//"):
                candidate = "https:" + candidate
            if candidate.lower().startswith(("https://", "http://")):
                yield parse_address(candidate)


def parse_address(url: str) -> Address | None:
    """Accept a single HTTP(S) address or bare domain, preserving IDNA host identity."""
    if not url or re.search(r"[\s\x00-\x1f\\<>]", url):
        return None
    explicit = url.lower().startswith(("http://", "https://"))
    try:
        parts = urlsplit(url if explicit else "https://" + url)
        if not parts.hostname or (
            not explicit and (parts.username is not None or "://" in parts.netloc)
        ):
            return None
        port = parts.port
        if port == 0 or parts.netloc.endswith(":"):
            return None
        if (parts.scheme, port) in {("http", 80), ("https", 443)}:
            port = None
        host = unquote(parts.hostname, errors="strict").removesuffix(".")
        if "%" in host or host.endswith("."):
            return None
        try:
            host = str(ipaddress.ip_address(host))
            ip = True
        except ValueError:
            host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii")
            if "." not in host or host.rsplit(".", 1)[1].isdigit():
                return None
            ip = False
        return Address(
            host,
            parts.path or "/",
            parts.query,
            port,
            parts.username is not None,
            parts.scheme == "http",
            ip,
        )
    except (UnicodeError, ValueError, idna.IDNAError):
        return None


def load_phishing_urls(filename: str | None) -> frozenset[tuple]:
    """Read a local one-URL-per-line snapshot once at startup. No remote lookups."""
    if not filename:
        return frozenset()
    entries = set()
    with Path(filename).open(encoding="utf-8-sig") as lines:
        for number, line in enumerate(lines, 1):
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            address = parse_address(url)
            if address is None:
                raise ValueError(f"Invalid phishing list URL on line {number}")
            entries.add(address.key)
    return frozenset(entries)
