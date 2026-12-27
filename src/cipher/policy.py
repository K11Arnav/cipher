"""Policy layer (Pillar 3) for ScamShield / Cipher.

Provides Pydantic v2 models for configurable policy rules and deterministic
verdict evaluation combining blocklists, analyst-defined custom rules,
protective transactional OTP guards, and probability/risk thresholds.

Precedence (highest to lowest):
1. Blocklisted senders / domains -> ``BLOCK``
2. Enabled custom rules (most restrictive matching action wins)
3. Protective transactional OTP / alert guard -> ``ALLOW``
4. Risk and probability thresholds (``BLOCK`` before ``FLAG_REVIEW``)
5. Default ``ALLOW``
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

MatchType = Literal["keyword", "regex", "domain", "sender"]
Action = Literal["ALLOW", "FLAG_REVIEW", "BLOCK"]
Verdict = Literal["ALLOW", "FLAG_REVIEW", "BLOCK"]

_ACTION_RANK: dict[str, int] = {"ALLOW": 0, "FLAG_REVIEW": 1, "BLOCK": 2}

DEFAULT_ALLOWLIST_SENDERS: tuple[str, ...] = (
    "HDFCBK",
    "SBIBNK",
    "SBIPSG",
    "SBIINB",
    "ICICIB",
    "AXISBK",
    "KOTAKB",
    "PAYTMB",
    "PHONPE",
    "AIRTEL",
    "JIOINF",
    "AMZNIN",
    "FLPKRT",
    "UIDAI",
    "INPOST",
)

DEFAULT_ALLOWLIST_DOMAINS: tuple[str, ...] = (
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "paytm.com",
    "phonepe.com",
    "npci.org.in",
    "indiapost.gov.in",
    "uidai.gov.in",
    "amazon.in",
    "flipkart.com",
    "myntra.com",
)

# Matches hostnames such as ``example.com`` and ``sub.example.co.in``.  It is
# intentionally conservative (alphabetic TLD, 2-24 chars) to avoid treating
# currency amounts like ``Rs.500`` as domains.
_DOMAIN_RE = re.compile(
    r"(?<![a-zA-Z0-9._-])"
    r"((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})"
    r"(?![a-zA-Z0-9-])"
)


def _utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string with a ``Z`` suffix."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


class CustomRule(BaseModel):
    """Analyst-defined rule evaluated before thresholds."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1, max_length=120)
    pattern: str = Field(..., min_length=1, max_length=300)
    match_type: MatchType
    action: Action
    category: str = "custom_rule"
    enabled: bool = True
    created_at: str = Field(default_factory=_utc_now_iso)


class PolicyConfig(BaseModel):
    """Persisted policy configuration for verdict evaluation."""

    scam_block_threshold: float = Field(0.65, ge=0.05, le=0.99)
    scam_review_threshold: float = Field(0.35, ge=0.05, le=0.99)
    spam_block_threshold: float = Field(0.80, ge=0.05, le=0.99)
    protect_verified_dlt_otps: bool = True
    allowlist_senders: list[str] = Field(
        default_factory=lambda: list(DEFAULT_ALLOWLIST_SENDERS)
    )
    allowlist_domains: list[str] = Field(
        default_factory=lambda: list(DEFAULT_ALLOWLIST_DOMAINS)
    )
    blocklist_senders: list[str] = Field(default_factory=list)
    blocklist_domains: list[str] = Field(default_factory=list)
    custom_rules: list[CustomRule] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    """Result of evaluating a scored message against a policy."""

    verdict: Verdict
    matched_rules: list[str] = Field(default_factory=list)
    reason: str = ""


def _normalize_domain(value: str) -> str:
    """Normalize a domain or domain rule pattern for comparison."""
    normalized = str(value).strip().lower().lstrip("*.")
    return normalized.strip(".")


def extract_domains(message: str) -> list[str]:
    """Extract unique lowercase domains/hostnames referenced in a message."""
    if not message:
        return []
    seen: set[str] = set()
    domains: list[str] = []
    for match in _DOMAIN_RE.finditer(message):
        domain = match.group(1).lower().strip(".")
        if domain and domain not in seen:
            seen.add(domain)
            domains.append(domain)
    return domains


def _normalize_domains(domains: list[str] | None) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for domain in domains or []:
        value = _normalize_domain(domain)
        if value and value not in seen:
            seen.add(value)
            normalized.append(value)
    return normalized


def _domain_matches(domain: str, pattern: str) -> bool:
    """Return True when ``domain`` equals ``pattern`` or is its subdomain."""
    if not domain or not pattern:
        return False
    return domain == pattern or domain.endswith(f".{pattern}")


def _match_custom_rule(
    rule: CustomRule,
    message: str,
    sender_norm: str | None,
    domains: list[str],
) -> bool:
    pattern = rule.pattern
    if rule.match_type == "keyword":
        return bool(pattern) and pattern.lower() in message.lower()
    if rule.match_type == "regex":
        try:
            return re.search(pattern, message, re.IGNORECASE) is not None
        except re.error:
            # Malformed analyst regexes never crash scoring; they simply do
            # not match.
            return False
    if rule.match_type == "domain":
        normalized_pattern = _normalize_domain(pattern)
        if not normalized_pattern:
            return False
        return any(_domain_matches(domain, normalized_pattern) for domain in domains)
    if rule.match_type == "sender":
        normalized_pattern = pattern.strip().lower()
        return bool(sender_norm) and sender_norm == normalized_pattern
    return False


def evaluate_policy(
    probabilities: dict[str, float],
    risk_score: float,
    prediction: str,
    policy: PolicyConfig,
    message: str = "",
    sender_header: str | None = None,
    domains: list[str] | None = None,
    is_verified_dlt: bool = False,
    is_protective_transactional: bool = False,
    has_critical_threat: bool = False,
) -> PolicyDecision:
    """Evaluate a message against ``policy`` and return a deterministic decision.

    ``is_verified_dlt`` is accepted for caller convenience and API symmetry;
    the protective guard is governed by ``policy.protect_verified_dlt_otps``,
    ``is_protective_transactional`` and ``has_critical_threat``.
    """
    _ = is_verified_dlt
    probabilities = probabilities or {}
    message = message or ""
    risk = float(risk_score)
    sender_text = sender_header.strip() if sender_header else None
    sender_norm = sender_text.lower() if sender_text else None

    extracted_domains = (
        _normalize_domains(domains)
        if domains is not None
        else extract_domains(message)
    )

    # 1. Blocklists always take highest precedence for safety.
    block_rules: list[str] = []
    block_reasons: list[str] = []
    if sender_norm:
        for entry in policy.blocklist_senders:
            normalized_entry = entry.strip().lower()
            if normalized_entry and sender_norm == normalized_entry:
                block_rules.append("blocklist_sender")
                block_reasons.append(f"Sender '{sender_text}' is blocklisted")
                break
    for entry in policy.blocklist_domains:
        normalized_entry = _normalize_domain(entry)
        if not normalized_entry:
            continue
        for domain in extracted_domains:
            if _domain_matches(domain, normalized_entry):
                block_rules.append(f"blocklist_domain:{normalized_entry}")
                block_reasons.append(
                    f"Domain '{domain}' matches blocklisted domain '{normalized_entry}'"
                )
                break
    if block_rules:
        return PolicyDecision(
            verdict="BLOCK",
            matched_rules=block_rules,
            reason="; ".join(block_reasons),
        )

    # 2. Enabled custom rules.  When several match, the most restrictive
    # action wins (BLOCK > FLAG_REVIEW > ALLOW).
    matched_custom = [
        rule
        for rule in policy.custom_rules
        if rule.enabled
        and _match_custom_rule(rule, message, sender_norm, extracted_domains)
    ]
    if matched_custom:
        top_action: Action = max(
            (rule.action for rule in matched_custom),
            key=lambda action: _ACTION_RANK[action],
        )
        top_names = [
            rule.name for rule in matched_custom if rule.action == top_action
        ]
        return PolicyDecision(
            verdict=top_action,
            matched_rules=[rule.id for rule in matched_custom],
            reason=(
                f"Custom rule(s) matched: {', '.join(top_names)} -> {top_action} "
                f"(most restrictive of {len(matched_custom)} matching rule(s))"
            ),
        )

    # 3. Protective transactional OTP/alert guard.
    if (
        policy.protect_verified_dlt_otps
        and is_protective_transactional
        and not has_critical_threat
    ):
        return PolicyDecision(
            verdict="ALLOW",
            matched_rules=[],
            reason="Protected transactional OTP/alert without threat indicators",
        )

    # 4. Risk and probability thresholds.  Collect all BLOCK triggers first so
    # a block-worthy signal is never downgraded to FLAG_REVIEW.
    scam_p = float(probabilities.get("scam", 0.0) or 0.0)
    spam_p = float(probabilities.get("spam", 0.0) or 0.0)

    hard_block_rules: list[str] = []
    hard_block_reasons: list[str] = []

    if has_critical_threat and scam_p >= policy.scam_review_threshold:
        hard_block_rules.append("threshold_critical_threat")
        hard_block_reasons.append(
            f"Critical threat with scam probability {scam_p:.2f} >= "
            f"review threshold {policy.scam_review_threshold:.2f}"
        )
    if scam_p >= policy.scam_block_threshold:
        hard_block_rules.append("threshold_scam_block")
        hard_block_reasons.append(
            f"Scam probability {scam_p:.2f} >= block threshold "
            f"{policy.scam_block_threshold:.2f}"
        )
    if risk >= 75.0:
        hard_block_rules.append("threshold_risk_block")
        hard_block_reasons.append(f"Risk score {risk:.1f} >= 75.0")
    if prediction == "spam" and spam_p >= policy.spam_block_threshold:
        hard_block_rules.append("threshold_spam_block")
        hard_block_reasons.append(
            f"Spam probability {spam_p:.2f} >= block threshold "
            f"{policy.spam_block_threshold:.2f} for spam prediction"
        )
    if hard_block_rules:
        return PolicyDecision(
            verdict="BLOCK",
            matched_rules=hard_block_rules,
            reason="; ".join(hard_block_reasons),
        )

    review_rules: list[str] = []
    review_reasons: list[str] = []
    if scam_p >= policy.scam_review_threshold:
        review_rules.append("threshold_scam_review")
        review_reasons.append(
            f"Scam probability {scam_p:.2f} >= review threshold "
            f"{policy.scam_review_threshold:.2f}"
        )
    if risk >= 45.0:
        review_rules.append("threshold_risk_review")
        review_reasons.append(f"Risk score {risk:.1f} >= 45.0")
    if prediction == "spam":
        review_rules.append("threshold_spam_review")
        review_reasons.append(
            f"Predicted spam with spam probability {spam_p:.2f} below block "
            f"threshold {policy.spam_block_threshold:.2f}"
        )
    if review_rules:
        return PolicyDecision(
            verdict="FLAG_REVIEW",
            matched_rules=review_rules,
            reason="; ".join(review_reasons),
        )

    return PolicyDecision(
        verdict="ALLOW",
        matched_rules=[],
        reason="No policy rules or risk thresholds triggered",
    )
