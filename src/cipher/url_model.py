"""URL-only phishing classifier: features computed from the address string.

Trained on PhiUSIIL (see scripts/train_email_url.py). Never fetches the
page. The companion heuristic checker in links.py stays authoritative for
known-brand impersonation; this model adds statistical signals (length,
subdomain depth, entropy, digits, suspicious TLD, IP host, ...) and returns
a phishing probability the API/UI can present alongside the heuristics.
"""

from __future__ import annotations

import ipaddress
import math
import re
from pathlib import Path
from urllib.parse import urlsplit

import joblib

from cipher.links import parse_address

SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "link", "site", "online", "club", "buzz", "fun",
    "live", "work", "space", "icu", "rest", "pw", "cc", "su", "cf", "tk", "ml", "ga", "gq",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "cutt.ly",
    "shorturl.at", "rebrand.ly", "bl.ink", "ow.ly", "buff.ly", "s.id", "q.gs",
}
SUSPICIOUS_WORDS = (
    "login", "signin", "sign-in", "verify", "secure", "account", "kyc", "update",
    "confirm", "bank", "payment", "pay", "wallet", "bonus", "claim", "prize",
    "free", "crypto", "support", "auth", "reset", "password",
)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def url_features(url: str) -> dict[str, float]:
    """All features are derived from the string only (no network, no DNS)."""
    parsed = parse_address(url)
    raw = url.strip().lower()
    if parsed is None:
        parts = urlsplit(raw if "://" in raw else "https://" + raw)
        host, path, query = parts.netloc, parts.path or "", parts.query or ""
    else:
        host, path, query = parsed.host, parsed.path or "", parsed.query or ""
    host = host.rstrip(".")
    labels = [p for p in host.split(".") if p]
    tld = labels[-1] if len(labels) >= 2 else ""
    try:
        ipaddress.ip_address(host)
        is_ip = 1.0
    except ValueError:
        is_ip = 0.0
    full = f"{host}{path}?{query}"
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
    return {
        "url_length": float(len(full)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_labels": float(len(labels)),
        "subdomain_length": float(len(subdomain)),
        "num_subdomains": float(max(0, len(labels) - 2)),
        "has_https": 1.0 if raw.startswith("https://") else 0.0,
        "has_ip_host": is_ip,
        "is_shortener": 1.0 if host.removeprefix("www.") in SHORTENERS else 0.0,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "tld_length": float(len(tld)),
        "digit_ratio": sum(c.isdigit() for c in full) / max(1, len(full)),
        "letter_ratio": sum(c.isalpha() for c in full) / max(1, len(full)),
        "hyphen_ratio": host.count("-") / max(1, len(host)),
        "num_hyphens_host": float(host.count("-")),
        "num_digits_host": float(sum(c.isdigit() for c in host)),
        "num_special_chars": float(sum(not c.isalnum() and c != "." for c in full)),
        "special_char_ratio": sum(not c.isalnum() and c != "." for c in full) / max(1, len(full)),
        "num_query_params": float(0 if not query else query.count("&") + 1),
        "has_at_sign": 1.0 if "@" in raw else 0.0,
        "has_port": 1.0 if re.search(r":\d+[/:?#]|:\d+$", raw.split("/")[2] if "://" in raw else raw) else 0.0,
        "path_depth": float(path.count("/")),
        "has_redirect_param": 1.0 if re.search(r"(redirect|url|next|continue|return|goto)=", query) else 0.0,
        "suspicious_word_count": float(sum(w in full for w in SUSPICIOUS_WORDS)),
        "host_entropy": _entropy(host),
        "url_entropy": _entropy(full),
        "punycode": 1.0 if "xn--" in host else 0.0,
        "double_slash_path": 1.0 if "//" in path else 0.0,
        "ends_with_slash": 1.0 if path.endswith("/") else 0.0,
    }


FEATURE_NAMES = list(url_features("https://www.example.com/login?a=1").keys())


def feature_vector(url: str) -> list[float]:
    feats = url_features(url)
    return [feats[name] for name in FEATURE_NAMES]


class UrlModel:
    def __init__(self, bundle: dict):
        self.model = bundle["model"]
        self.threshold = float(bundle.get("threshold", 0.5))

    def predict(self, url: str) -> dict:
        import numpy as np

        proba = float(self.model.predict_proba(np.array([feature_vector(url)]))[0, 1])
        if proba >= 0.8:
            verdict = "LIKELY_PHISHING"
        elif proba >= self.threshold:
            verdict = "SUSPICIOUS"
        else:
            verdict = "LIKELY_LEGIT"
        return {"phishing_probability": proba, "model_verdict": verdict}


def load_url_model(path: str | Path) -> UrlModel | None:
    path = Path(path)
    if not path.exists():
        return None
    return UrlModel(joblib.load(path))
