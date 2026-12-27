"""Tests for the policy evaluation engine and SQLite storage layer."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from cipher.policy import (
    CustomRule,
    PolicyConfig,
    PolicyDecision,
    evaluate_policy,
    extract_domains,
)
from cipher.storage import ScamShieldStore

LOW_PROBS: dict[str, float] = {"legit": 0.95, "spam": 0.03, "scam": 0.02}


# ---------------------------------------------------------------------------
# Policy tests
# ---------------------------------------------------------------------------
def test_policy_config_defaults_and_validation() -> None:
    policy = PolicyConfig()
    assert policy.scam_block_threshold == 0.65
    assert policy.scam_review_threshold == 0.35
    assert policy.spam_block_threshold == 0.80
    assert policy.protect_verified_dlt_otps is True
    assert "HDFCBK" in policy.allowlist_senders
    assert len(policy.allowlist_senders) == 15
    assert "sbi.co.in" in policy.allowlist_domains
    assert len(policy.allowlist_domains) == 14
    assert policy.blocklist_senders == []
    assert policy.blocklist_domains == []
    assert policy.custom_rules == []

    with pytest.raises(ValidationError):
        PolicyConfig(scam_block_threshold=0.01)
    with pytest.raises(ValidationError):
        PolicyConfig(scam_review_threshold=1.0)


def test_custom_rule_defaults_and_validation() -> None:
    rule = CustomRule(
        name="Block crypto",
        pattern="crypto",
        match_type="keyword",
        action="BLOCK",
    )
    uuid.UUID(rule.id)
    assert rule.category == "custom_rule"
    assert rule.enabled is True
    assert rule.created_at.endswith("Z")

    with pytest.raises(ValidationError):
        CustomRule(name="", pattern="x", match_type="keyword", action="BLOCK")
    with pytest.raises(ValidationError):
        CustomRule(
            name="Bad", pattern="x", match_type="email", action="BLOCK"
        )
    with pytest.raises(ValidationError):
        PolicyDecision(verdict="MAYBE", reason="nope")


def test_blocklist_takes_precedence_over_custom_rules_and_otp_guard() -> None:
    policy = PolicyConfig(
        blocklist_senders=["BADSL"],
        blocklist_domains=["evil-scheme.com"],
        custom_rules=[
            CustomRule(
                name="Allow bad sender",
                pattern="badsl",
                match_type="sender",
                action="ALLOW",
            )
        ],
    )
    decision = evaluate_policy(
        probabilities={"legit": 0.0, "spam": 0.0, "scam": 0.0},
        risk_score=0.0,
        prediction="legit",
        policy=policy,
        message="plain text",
        sender_header="  badsl  ",
        is_verified_dlt=True,
        is_protective_transactional=True,
    )
    assert decision.verdict == "BLOCK"
    assert "blocklist_sender" in decision.matched_rules
    assert "blocklisted" in decision.reason.lower()

    domain_decision = evaluate_policy(
        probabilities={"legit": 0.1, "spam": 0.0, "scam": 0.0},
        risk_score=20.0,
        prediction="legit",
        policy=policy,
        message="Click https://pay.evil-scheme.com/now to claim",
        sender_header="SAFE",
        is_verified_dlt=True,
        is_protective_transactional=True,
    )
    assert domain_decision.verdict == "BLOCK"
    assert "blocklist_domain:evil-scheme.com" in domain_decision.matched_rules


def test_blocklist_domain_suffix_boundary() -> None:
    policy = PolicyConfig(blocklist_domains=["evil.com"])
    # A lookalike domain that merely ends with the same characters must not
    # match; only an exact domain or a true subdomain matches.
    allowed = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=policy,
        message="visit notevil.com",
        domains=["notevil.com"],
    )
    assert allowed.verdict == "ALLOW"

    blocked = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=policy,
        message="visit secure.evil.com",
    )
    assert blocked.verdict == "BLOCK"
    assert blocked.matched_rules == ["blocklist_domain:evil.com"]


def test_custom_rules_most_restrictive_action_wins() -> None:
    allow_rule = CustomRule(
        name="Allow keyword",
        pattern="hello",
        match_type="keyword",
        action="ALLOW",
    )
    review_rule = CustomRule(
        name="Review regex",
        pattern=r"urgent\s+\d+",
        match_type="regex",
        action="FLAG_REVIEW",
    )
    block_rule = CustomRule(
        name="Block sender",
        pattern="HDFCBK",
        match_type="sender",
        action="BLOCK",
    )
    policy = PolicyConfig(custom_rules=[allow_rule, review_rule, block_rule])
    decision = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=policy,
        message="hello urgent 42",
        sender_header="hdfcbk",
    )
    assert decision.verdict == "BLOCK"
    assert set(decision.matched_rules) == {
        allow_rule.id,
        review_rule.id,
        block_rule.id,
    }
    assert "Block sender" in decision.reason

    # The same set in a different order still resolves to BLOCK.
    reversed_policy = PolicyConfig(custom_rules=[block_rule, review_rule, allow_rule])
    assert (
        evaluate_policy(
            probabilities=LOW_PROBS,
            risk_score=5.0,
            prediction="legit",
            policy=reversed_policy,
            message="hello urgent 42",
            sender_header="HDFCBK",
        ).verdict
        == "BLOCK"
    )


def test_custom_allow_rule_overrides_thresholds_and_disabled_rules_ignored() -> None:
    allow_rule = CustomRule(
        name="Trusted promo",
        pattern="safe promo",
        match_type="keyword",
        action="ALLOW",
    )
    policy = PolicyConfig(custom_rules=[allow_rule])
    decision = evaluate_policy(
        probabilities={"legit": 0.01, "spam": 0.01, "scam": 0.98},
        risk_score=95.0,
        prediction="scam",
        policy=policy,
        message="SAFE PROMO for you",
    )
    assert decision.verdict == "ALLOW"
    assert decision.matched_rules == [allow_rule.id]

    disabled_rule = CustomRule(
        name="Disabled block",
        pattern="safe promo",
        match_type="keyword",
        action="BLOCK",
        enabled=False,
    )
    disabled_policy = PolicyConfig(custom_rules=[disabled_rule])
    decision = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=disabled_policy,
        message="safe promo",
    )
    assert decision.verdict == "ALLOW"
    assert decision.matched_rules == []


def test_custom_rule_match_types_and_invalid_regex() -> None:
    # Regex match.
    regex_rule = CustomRule(
        name="Currency demand",
        pattern=r"rs\.?\s*\d{4,}",
        match_type="regex",
        action="FLAG_REVIEW",
    )
    policy = PolicyConfig(custom_rules=[regex_rule])
    decision = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=policy,
        message="Pay RS.5000 immediately",
    )
    assert decision.verdict == "FLAG_REVIEW"
    assert decision.matched_rules == [regex_rule.id]

    # Invalid regex must not crash and must simply not match.
    broken_rule = CustomRule(
        name="Broken regex",
        pattern="([",
        match_type="regex",
        action="BLOCK",
    )
    broken_policy = PolicyConfig(custom_rules=[broken_rule])
    safe = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=broken_policy,
        message="anything at all",
    )
    assert safe.verdict == "ALLOW"
    assert safe.matched_rules == []

    blocked_by_threshold = evaluate_policy(
        probabilities={"legit": 0.01, "spam": 0.01, "scam": 0.9},
        risk_score=80.0,
        prediction="scam",
        policy=broken_policy,
        message="anything at all",
    )
    assert blocked_by_threshold.verdict == "BLOCK"

    # Domain rule: exact and subdomain match, lookalike does not.
    domain_rule = CustomRule(
        name="Fake paytm domain",
        pattern="paytm.com",
        match_type="domain",
        action="BLOCK",
    )
    domain_policy = PolicyConfig(custom_rules=[domain_rule])
    assert (
        evaluate_policy(
            probabilities=LOW_PROBS,
            risk_score=5.0,
            prediction="legit",
            policy=domain_policy,
            message="visit secure.paytm.com",
        ).verdict
        == "BLOCK"
    )
    assert (
        evaluate_policy(
            probabilities=LOW_PROBS,
            risk_score=5.0,
            prediction="legit",
            policy=domain_policy,
            domains=["PAYTM.COM"],
        ).verdict
        == "BLOCK"
    )
    assert (
        evaluate_policy(
            probabilities=LOW_PROBS,
            risk_score=5.0,
            prediction="legit",
            policy=domain_policy,
            domains=["notpaytm.com"],
        ).verdict
        == "ALLOW"
    )

    # Sender rule uses case-insensitive equality, not suffix matching.
    sender_rule = CustomRule(
        name="Block bank impersonation",
        pattern="HDFCBK",
        match_type="sender",
        action="BLOCK",
    )
    sender_policy = PolicyConfig(custom_rules=[sender_rule])
    assert (
        evaluate_policy(
            probabilities=LOW_PROBS,
            risk_score=5.0,
            prediction="legit",
            policy=sender_policy,
            sender_header=" hdfcbk ",
        ).verdict
        == "BLOCK"
    )
    assert (
        evaluate_policy(
            probabilities=LOW_PROBS,
            risk_score=5.0,
            prediction="legit",
            policy=sender_policy,
            sender_header="AD-HDFCBK",
        ).verdict
        == "ALLOW"
    )


def test_extract_domains() -> None:
    domains = extract_domains(
        "Visit https://Pay.Evil.com/x and http://sub.sbi.co.in:8080/y "
        "or email user@example.org for Rs.500.00"
    )
    assert domains == ["pay.evil.com", "sub.sbi.co.in", "example.org"]


def test_protective_otp_guard() -> None:
    policy = PolicyConfig()
    protected = evaluate_policy(
        probabilities={"legit": 0.45, "spam": 0.05, "scam": 0.50},
        risk_score=30.0,
        prediction="scam",
        policy=policy,
        message="123456 is your OTP for transaction. Do not share.",
        is_protective_transactional=True,
        has_critical_threat=False,
    )
    assert protected.verdict == "ALLOW"
    assert protected.reason == (
        "Protected transactional OTP/alert without threat indicators"
    )

    # A critical threat bypasses the protective guard.
    critical = evaluate_policy(
        probabilities={"legit": 0.45, "spam": 0.05, "scam": 0.50},
        risk_score=30.0,
        prediction="scam",
        policy=policy,
        message="123456 is your OTP; share it now or account blocked",
        is_protective_transactional=True,
        has_critical_threat=True,
    )
    assert critical.verdict == "BLOCK"
    assert "threshold_critical_threat" in critical.matched_rules
    assert critical.reason != protected.reason

    # Policy toggle disables the guard.
    disabled_policy = PolicyConfig(protect_verified_dlt_otps=False)
    disabled = evaluate_policy(
        probabilities={"legit": 0.45, "spam": 0.05, "scam": 0.50},
        risk_score=30.0,
        prediction="scam",
        policy=disabled_policy,
        is_protective_transactional=True,
    )
    assert disabled.verdict == "FLAG_REVIEW"

    # Custom BLOCK rules still outrank the protective guard.
    custom_policy = PolicyConfig(
        custom_rules=[
            CustomRule(
                name="Block share OTP phrase",
                pattern="share it now",
                match_type="keyword",
                action="BLOCK",
            )
        ]
    )
    custom_block = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=custom_policy,
        message="Do not share it now?",
        is_protective_transactional=True,
    )
    assert custom_block.verdict == "BLOCK"


def test_risk_and_probability_thresholds() -> None:
    policy = PolicyConfig()

    scam_block = evaluate_policy(
        probabilities={"legit": 0.2, "spam": 0.1, "scam": 0.65},
        risk_score=50.0,
        prediction="scam",
        policy=policy,
    )
    assert scam_block.verdict == "BLOCK"
    assert "threshold_scam_block" in scam_block.matched_rules

    risk_block = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=75.0,
        prediction="legit",
        policy=policy,
    )
    assert risk_block.verdict == "BLOCK"
    assert risk_block.matched_rules == ["threshold_risk_block"]

    just_below_risk_block = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=74.99,
        prediction="legit",
        policy=policy,
    )
    assert just_below_risk_block.verdict == "FLAG_REVIEW"
    assert just_below_risk_block.matched_rules == ["threshold_risk_review"]

    scam_review = evaluate_policy(
        probabilities={"legit": 0.6, "spam": 0.05, "scam": 0.35},
        risk_score=10.0,
        prediction="legit",
        policy=policy,
    )
    assert scam_review.verdict == "FLAG_REVIEW"
    assert scam_review.matched_rules == ["threshold_scam_review"]

    risk_review = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=45.0,
        prediction="legit",
        policy=policy,
    )
    assert risk_review.verdict == "FLAG_REVIEW"
    assert risk_review.matched_rules == ["threshold_risk_review"]

    spam_block = evaluate_policy(
        probabilities={"legit": 0.05, "spam": 0.80, "scam": 0.15},
        risk_score=10.0,
        prediction="spam",
        policy=policy,
    )
    assert spam_block.verdict == "BLOCK"
    assert spam_block.matched_rules == ["threshold_spam_block"]

    # A hard spam BLOCK must not be downgraded by a mid-range risk score.
    spam_block_with_mid_risk = evaluate_policy(
        probabilities={"legit": 0.01, "spam": 0.95, "scam": 0.04},
        risk_score=50.0,
        prediction="spam",
        policy=policy,
    )
    assert spam_block_with_mid_risk.verdict == "BLOCK"
    assert "threshold_spam_block" in spam_block_with_mid_risk.matched_rules

    spam_review = evaluate_policy(
        probabilities={"legit": 0.25, "spam": 0.70, "scam": 0.05},
        risk_score=10.0,
        prediction="spam",
        policy=policy,
    )
    assert spam_review.verdict == "FLAG_REVIEW"
    assert spam_review.matched_rules == ["threshold_spam_review"]

    allowed = evaluate_policy(
        probabilities=LOW_PROBS,
        risk_score=5.0,
        prediction="legit",
        policy=policy,
        message="Your order has been delivered",
    )
    assert allowed.verdict == "ALLOW"
    assert allowed.matched_rules == []

    critical = evaluate_policy(
        probabilities={"legit": 0.55, "spam": 0.05, "scam": 0.40},
        risk_score=10.0,
        prediction="legit",
        policy=policy,
        has_critical_threat=True,
    )
    assert critical.verdict == "BLOCK"
    assert critical.matched_rules == ["threshold_critical_threat"]

    no_critical = evaluate_policy(
        probabilities={"legit": 0.55, "spam": 0.05, "scam": 0.40},
        risk_score=10.0,
        prediction="legit",
        policy=policy,
        has_critical_threat=False,
    )
    assert no_critical.verdict == "FLAG_REVIEW"


def test_custom_policy_thresholds_are_respected() -> None:
    strict_policy = PolicyConfig(
        scam_review_threshold=0.40,
        scam_block_threshold=0.90,
        spam_block_threshold=0.95,
    )
    assert (
        evaluate_policy(
            probabilities={"legit": 0.15, "spam": 0.0, "scam": 0.85},
            risk_score=20.0,
            prediction="scam",
            policy=strict_policy,
        ).verdict
        == "FLAG_REVIEW"
    )
    assert (
        evaluate_policy(
            probabilities={"legit": 0.10, "spam": 0.0, "scam": 0.90},
            risk_score=20.0,
            prediction="scam",
            policy=strict_policy,
        ).verdict
        == "BLOCK"
    )
    assert (
        evaluate_policy(
            probabilities={"legit": 0.01, "spam": 0.94, "scam": 0.05},
            risk_score=20.0,
            prediction="spam",
            policy=strict_policy,
        ).verdict
        == "FLAG_REVIEW"
    )
    assert (
        evaluate_policy(
            probabilities={"legit": 0.01, "spam": 0.96, "scam": 0.03},
            risk_score=20.0,
            prediction="spam",
            policy=strict_policy,
        ).verdict
        == "BLOCK"
    )


# ---------------------------------------------------------------------------
# Storage tests
# ---------------------------------------------------------------------------
@pytest.fixture()
def store(tmp_path: Path) -> ScamShieldStore:
    return ScamShieldStore(tmp_path / "nested" / "scamshield.db")


def _log(store: ScamShieldStore, **overrides: Any) -> str:
    params: dict[str, Any] = {
        "sender_id": "HDFCBK",
        "redacted_message": "Your OTP is <OTP>",
        "message_hash": "hash-default",
        "prediction": "legit",
        "verdict": "ALLOW",
        "risk_score": 10.0,
        "scam_category": "none",
        "probabilities": {"legit": 0.9, "spam": 0.05, "scam": 0.05},
        "signals": ["has_url"],
        "pii_redacted": {"otp": 1},
        "latency_ms": 12.5,
        "tenant_id": "default",
    }
    params.update(overrides)
    return store.log_audit(**params)


def test_store_initialization_creates_schema_and_wal(tmp_path: Path) -> None:
    db_path = tmp_path / "deep" / "nested" / "scamshield.db"
    store = ScamShieldStore(db_path)
    assert db_path.exists()

    conn = sqlite3.connect(str(db_path))
    try:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"audit_logs", "feedback", "policy_state"} <= tables

        audit_columns = [
            row[1] for row in conn.execute("PRAGMA table_info(audit_logs)")
        ]
        assert audit_columns == [
            "id",
            "created_at",
            "sender_id",
            "redacted_message",
            "message_hash",
            "prediction",
            "verdict",
            "risk_score",
            "scam_category",
            "probabilities_json",
            "signals_json",
            "pii_redacted_json",
            "latency_ms",
            "tenant_id",
            "reviewed",
            "reviewed_label",
        ]
        feedback_columns = [
            row[1] for row in conn.execute("PRAGMA table_info(feedback)")
        ]
        assert feedback_columns == [
            "id",
            "audit_id",
            "created_at",
            "sender_id",
            "redacted_message",
            "original_prediction",
            "correct_label",
            "reporter",
            "notes",
        ]
        policy_columns = [
            row[1] for row in conn.execute("PRAGMA table_info(policy_state)")
        ]
        assert policy_columns == ["id", "policy_json", "updated_at"]

        indexes = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' "
                "AND name LIKE 'idx_%'"
            )
        }
        assert {
            "idx_audit_logs_created_at",
            "idx_audit_logs_verdict",
            "idx_audit_logs_reviewed",
        } <= indexes
    finally:
        conn.close()

    memory_store = ScamShieldStore(":memory:")
    memory_id = _log(memory_store, redacted_message="In-memory audit")
    memory_entry = memory_store.get_audit_entry(memory_id)
    assert memory_entry is not None
    assert memory_entry["redacted_message"] == "In-memory audit"
    memory_store.save_policy(PolicyConfig(scam_block_threshold=0.70))
    assert memory_store.load_policy().scam_block_threshold == 0.70


def test_log_audit_and_get_audit_entry(store: ScamShieldStore) -> None:
    audit_id = _log(
        store,
        sender_id="SBIPSG",
        redacted_message="Your OTP is <OTP>",
        message_hash="deadbeef",
        prediction="legit",
        verdict="ALLOW",
        risk_score=7.5,
        scam_category="none",
        probabilities={"legit": 0.97, "spam": 0.02, "scam": 0.01},
        signals=["contains_otp", {"id": "has_url", "weight": 0.4}],
        pii_redacted={"otp": 1, "amount": 0},
        latency_ms=23.456,
        tenant_id="tenant-a",
    )
    uuid.UUID(audit_id)

    entry = store.get_audit_entry(audit_id)
    assert entry is not None
    assert entry["id"] == audit_id
    assert entry["created_at"].endswith("Z")
    assert entry["sender_id"] == "SBIPSG"
    assert entry["redacted_message"] == "Your OTP is <OTP>"
    assert entry["message_hash"] == "deadbeef"
    assert entry["prediction"] == "legit"
    assert entry["verdict"] == "ALLOW"
    assert entry["risk_score"] == 7.5
    assert entry["scam_category"] == "none"
    assert entry["probabilities"] == {"legit": 0.97, "spam": 0.02, "scam": 0.01}
    assert entry["signals"] == ["contains_otp", {"id": "has_url", "weight": 0.4}]
    assert entry["pii_redacted"] == {"otp": 1, "amount": 0}
    assert entry["latency_ms"] == 23.456
    assert entry["tenant_id"] == "tenant-a"
    assert entry["reviewed"] is False
    assert entry["reviewed_label"] is None

    default_id = _log(store)
    default_entry = store.get_audit_entry(default_id)
    assert default_entry is not None
    assert default_entry["tenant_id"] == "default"

    assert store.get_audit_entry("does-not-exist") is None


def test_list_audit_logs_pagination_filters_and_search(
    store: ScamShieldStore,
) -> None:
    id1 = _log(
        store,
        sender_id="HDFCBK",
        redacted_message="Your OTP is <OTP>",
        prediction="legit",
        verdict="ALLOW",
    )
    id2 = _log(
        store,
        sender_id="PROMO9",
        redacted_message="Win a FREE iPhone now",
        prediction="spam",
        verdict="FLAG_REVIEW",
        risk_score=55.0,
    )
    id3 = _log(
        store,
        sender_id="SCAMMO",
        redacted_message="KYC update urgent click here",
        prediction="scam",
        verdict="BLOCK",
        risk_score=88.0,
    )
    id4 = _log(
        store,
        sender_id="AMZNIN",
        redacted_message="Order delivered",
        prediction="legit",
        verdict="ALLOW",
    )
    id5 = _log(
        store,
        sender_id="OFFER1",
        redacted_message="100% bonus cashback_offer today",
        prediction="legit",
        verdict="FLAG_REVIEW",
        risk_score=50.0,
    )
    id6 = _log(
        store,
        sender_id="PCT",
        redacted_message="100x cashbackXoffer today",
        prediction="legit",
        verdict="ALLOW",
    )

    all_logs = store.list_audit_logs()
    assert all_logs["total"] == 6
    assert all_logs["limit"] == 50
    assert all_logs["offset"] == 0
    assert [item["id"] for item in all_logs["items"]] == [
        id6,
        id5,
        id4,
        id3,
        id2,
        id1,
    ]

    page = store.list_audit_logs(limit=2, offset=1)
    assert page["total"] == 6
    assert page["limit"] == 2
    assert page["offset"] == 1
    assert [item["id"] for item in page["items"]] == [id5, id4]

    beyond = store.list_audit_logs(limit=2, offset=100)
    assert beyond["items"] == []
    assert beyond["total"] == 6

    by_verdict = store.list_audit_logs(verdict="BLOCK")
    assert by_verdict["total"] == 1
    assert by_verdict["items"][0]["id"] == id3

    by_prediction = store.list_audit_logs(prediction="spam")
    assert by_prediction["total"] == 1
    assert by_prediction["items"][0]["id"] == id2

    combined = store.list_audit_logs(verdict="FLAG_REVIEW", prediction="legit")
    assert combined["total"] == 1
    assert combined["items"][0]["id"] == id5

    search_message = store.list_audit_logs(search="iphone")
    assert search_message["total"] == 1
    assert search_message["items"][0]["id"] == id2

    search_sender = store.list_audit_logs(search="amzn")
    assert search_sender["total"] == 1
    assert search_sender["items"][0]["id"] == id4

    # LIKE wildcards must be treated literally.
    search_percent = store.list_audit_logs(search="100%")
    assert search_percent["total"] == 1
    assert search_percent["items"][0]["id"] == id5

    search_underscore = store.list_audit_logs(search="cashback_")
    assert search_underscore["total"] == 1
    assert search_underscore["items"][0]["id"] == id5

    no_match = store.list_audit_logs(search="nonexistent-query")
    assert no_match["total"] == 0
    assert no_match["items"] == []


def test_review_queue_population_and_clearing(
    store: ScamShieldStore,
) -> None:
    flagged = _log(
        store,
        verdict="FLAG_REVIEW",
        prediction="scam",
        risk_score=10.0,
    )
    mid_risk_allow = _log(store, verdict="ALLOW", risk_score=50.0)
    mid_risk_block = _log(store, verdict="BLOCK", risk_score=60.0)
    high_risk_allow = _log(store, verdict="ALLOW", risk_score=90.0)
    low_risk_allow = _log(store, verdict="ALLOW", risk_score=34.99)
    low_risk_block = _log(store, verdict="BLOCK", risk_score=30.0)
    flagged_high = _log(
        store,
        verdict="FLAG_REVIEW",
        prediction="spam",
        risk_score=80.0,
    )
    boundary_low = _log(store, verdict="ALLOW", risk_score=35.0)
    boundary_high = _log(store, verdict="ALLOW", risk_score=75.0)

    queue = store.get_review_queue()
    queue_ids = [item["id"] for item in queue]
    assert queue_ids == [
        boundary_high,
        boundary_low,
        flagged_high,
        mid_risk_block,
        mid_risk_allow,
        flagged,
    ]
    assert high_risk_allow not in queue_ids
    assert low_risk_allow not in queue_ids
    assert low_risk_block not in queue_ids

    assert [item["id"] for item in store.get_review_queue(limit=2)] == [
        boundary_high,
        boundary_low,
    ]

    feedback = store.submit_feedback(
        correct_label="legit",
        redacted_message="Misclassified transactional alert",
        original_prediction="scam",
        audit_id=flagged,
        sender_id="HDFCBK",
        reporter="analyst-1",
        notes="False positive",
    )
    assert feedback["audit_id"] == flagged

    entry = store.get_audit_entry(flagged)
    assert entry is not None
    assert entry["reviewed"] is True
    assert entry["reviewed_label"] == "legit"

    queue_after = [item["id"] for item in store.get_review_queue()]
    assert flagged not in queue_after
    assert len(queue_after) == 5

    # Feedback without an audit_id leaves the review queue unchanged.
    store.submit_feedback(
        correct_label="spam",
        redacted_message="Unlinked feedback",
        original_prediction="spam",
    )
    assert len(store.get_review_queue()) == 5


def test_submit_and_list_feedback(store: ScamShieldStore) -> None:
    audit_id = _log(store, verdict="BLOCK", prediction="scam", risk_score=90.0)

    first = store.submit_feedback(
        correct_label="legit",
        redacted_message="Your OTP is <OTP>",
        original_prediction="scam",
        audit_id=audit_id,
        sender_id="HDFCBK",
        reporter="analyst-1",
        notes="Actually a bank OTP",
    )
    uuid.UUID(first["id"])
    assert first["audit_id"] == audit_id
    assert first["created_at"].endswith("Z")
    assert first["sender_id"] == "HDFCBK"
    assert first["redacted_message"] == "Your OTP is <OTP>"
    assert first["original_prediction"] == "scam"
    assert first["correct_label"] == "legit"
    assert first["reporter"] == "analyst-1"
    assert first["notes"] == "Actually a bank OTP"

    second = store.submit_feedback(
        correct_label="scam",
        redacted_message="KYC expired click link",
        original_prediction="legit",
    )
    assert second["audit_id"] is None
    assert second["sender_id"] is None
    assert second["reporter"] == "analyst"
    assert second["notes"] == ""

    listed = store.list_feedback()
    assert [item["id"] for item in listed] == [second["id"], first["id"]]
    assert [item["id"] for item in store.list_feedback(limit=1)] == [second["id"]]

    entry = store.get_audit_entry(audit_id)
    assert entry is not None
    assert entry["reviewed"] is True
    assert entry["reviewed_label"] == "legit"


def test_export_feedback_jsonl(store: ScamShieldStore) -> None:
    assert store.export_feedback_jsonl() == ""

    store.submit_feedback(
        correct_label="legit",
        redacted_message="Pay ₹500 to <UPI>",
        original_prediction="scam",
        sender_id="PAYTMB",
        reporter="analyst",
        notes="Verified merchant",
    )
    store.submit_feedback(
        correct_label="scam",
        redacted_message="Your account will be frozen",
        original_prediction="legit",
        sender_id=None,
        notes="",
    )

    exported = store.export_feedback_jsonl()
    assert exported.endswith("\n")
    lines = exported.splitlines()
    assert len(lines) == 2
    records = [json.loads(line) for line in lines]

    assert list(records[0].keys()) == [
        "text",
        "label",
        "original_prediction",
        "sender_id",
        "created_at",
        "notes",
    ]
    assert records[0]["text"] == "Pay ₹500 to <UPI>"
    assert records[0]["label"] == "legit"
    assert records[0]["original_prediction"] == "scam"
    assert records[0]["sender_id"] == "PAYTMB"
    assert records[0]["notes"] == "Verified merchant"
    assert records[0]["created_at"].endswith("Z")

    assert records[1]["text"] == "Your account will be frozen"
    assert records[1]["label"] == "scam"
    assert records[1]["original_prediction"] == "legit"
    assert records[1]["sender_id"] is None
    assert records[1]["notes"] == ""


def test_ops_summary_empty_store(store: ScamShieldStore) -> None:
    summary = store.get_ops_summary()
    assert summary == {
        "total_scored": 0,
        "verdict_counts": {"ALLOW": 0, "FLAG_REVIEW": 0, "BLOCK": 0},
        "prediction_counts": {"legit": 0, "spam": 0, "scam": 0},
        "category_counts": {},
        "review_queue_size": 0,
        "feedback_count": 0,
        "false_positive_count": 0,
        "false_negative_count": 0,
        "agreement_rate": None,
        "avg_latency_ms": 0.0,
        "p95_latency_ms": 0.0,
        "top_signals": [],
    }


def test_ops_summary_accuracy(store: ScamShieldStore) -> None:
    a1 = _log(
        store,
        sender_id="A",
        prediction="legit",
        verdict="ALLOW",
        risk_score=10.0,
        scam_category="none",
        latency_ms=10.0,
        signals=["has_url", "contains_otp"],
    )
    a2 = _log(
        store,
        sender_id="B",
        prediction="legit",
        verdict="ALLOW",
        risk_score=20.0,
        scam_category="none",
        latency_ms=20.0,
        signals=["has_url"],
    )
    a3 = _log(
        store,
        sender_id="C",
        prediction="spam",
        verdict="FLAG_REVIEW",
        risk_score=50.0,
        scam_category="promotional",
        latency_ms=30.0,
        signals=["has_url", "urgency"],
    )
    a4 = _log(
        store,
        sender_id="D",
        prediction="spam",
        verdict="BLOCK",
        risk_score=82.0,
        scam_category="promotional",
        latency_ms=40.0,
        signals=["has_url"],
    )
    _log(
        store,
        sender_id="E",
        prediction="scam",
        verdict="BLOCK",
        risk_score=95.0,
        scam_category="phishing",
        latency_ms=100.0,
        signals=["has_url", "shortened_url", "urgency"],
    )
    _log(
        store,
        sender_id="F",
        prediction="scam",
        verdict="FLAG_REVIEW",
        risk_score=40.0,
        scam_category="otp_fraud",
        latency_ms=50.0,
        signals=["contains_otp"],
    )

    store.submit_feedback(
        correct_label="legit",
        redacted_message="Promo false positive",
        original_prediction="spam",
        audit_id=a3,
        sender_id="C",
        notes="FP",
    )
    store.submit_feedback(
        correct_label="scam",
        redacted_message="Missed scam",
        original_prediction="legit",
        audit_id=a1,
        sender_id="A",
        notes="FN",
    )
    store.submit_feedback(
        correct_label="spam",
        redacted_message="Correct spam",
        original_prediction="spam",
        audit_id=a4,
        sender_id="D",
    )
    store.submit_feedback(
        correct_label="scam",
        redacted_message="Correct scam",
        original_prediction="scam",
        sender_id="E",
    )
    store.submit_feedback(
        correct_label="legit",
        redacted_message="Another FP",
        original_prediction="scam",
        sender_id="E",
    )
    store.submit_feedback(
        correct_label="spam",
        redacted_message="Another FN",
        original_prediction="legit",
        sender_id="A",
    )

    summary = store.get_ops_summary()
    assert summary["total_scored"] == 6
    assert summary["verdict_counts"] == {
        "ALLOW": 2,
        "FLAG_REVIEW": 2,
        "BLOCK": 2,
    }
    assert summary["prediction_counts"] == {"legit": 2, "spam": 2, "scam": 2}
    assert summary["category_counts"] == {
        "none": 2,
        "promotional": 2,
        "phishing": 1,
        "otp_fraud": 1,
    }
    # a3 was reviewed via feedback; only the unflagged-risk FLAG_REVIEW (id 6)
    # remains in the queue.
    assert summary["review_queue_size"] == 1
    assert summary["feedback_count"] == 6
    assert summary["false_positive_count"] == 2
    assert summary["false_negative_count"] == 2
    assert summary["agreement_rate"] == pytest.approx(2 / 6)
    assert summary["avg_latency_ms"] == pytest.approx(250.0 / 6)
    # Nearest-rank p95 over 6 values: ceil(0.95 * 6) = 6th value = 100.0.
    assert summary["p95_latency_ms"] == 100.0

    top_signals = summary["top_signals"]
    assert top_signals[0] == {"signal": "has_url", "count": 5}
    counts = {item["signal"]: item["count"] for item in top_signals}
    assert counts == {
        "has_url": 5,
        "contains_otp": 2,
        "urgency": 2,
        "shortened_url": 1,
    }
    assert len(top_signals) == 4
    assert [item["count"] for item in top_signals] == [5, 2, 2, 1]


def test_ops_summary_top_signals_limit_and_shapes(
    store: ScamShieldStore,
) -> None:
    _log(store, signals=["s1", "s2"])
    _log(store, signals=["s1", "s3"])
    _log(store, signals=["s1", "s2", "s1"])
    _log(store, signals={"has_url": True, "zero_flag": 0})
    _log(store, signals='["s1"]')

    top_signals = store.get_ops_summary()["top_signals"]
    counts = {item["signal"]: item["count"] for item in top_signals}
    # Duplicate entries within a single audit row count once.
    assert counts["s1"] == 3
    assert counts["s2"] == 2
    assert counts["s3"] == 1
    assert counts["has_url"] == 1
    assert "zero_flag" not in counts

    # Only the top ten signals are returned.
    for row in range(15):
        row_signals = [f"sig-{i:02d}" for i in range(12) if row < 15 - i]
        _log(store, signals=row_signals)
    top_ten = store.get_ops_summary()["top_signals"]
    assert len(top_ten) == 10
    assert top_ten[0] == {"signal": "sig-00", "count": 15}
    assert top_ten[9] == {"signal": "sig-09", "count": 6}


def test_policy_persistence_across_reinstantiation(tmp_path: Path) -> None:
    db_path = tmp_path / "policy.db"
    store = ScamShieldStore(db_path)

    default_policy = store.load_policy()
    assert default_policy == PolicyConfig()

    custom = PolicyConfig(
        scam_block_threshold=0.80,
        scam_review_threshold=0.40,
        spam_block_threshold=0.85,
        protect_verified_dlt_otps=False,
        blocklist_senders=["SPAMMER"],
        blocklist_domains=["bad.example"],
        allowlist_domains=["custom.bank.in"],
        custom_rules=[
            CustomRule(
                name="Block crypto",
                pattern=r"crypto\s+investment",
                match_type="regex",
                action="BLOCK",
                category="investment",
            ),
            CustomRule(
                name="Review lottery",
                pattern="lottery",
                match_type="keyword",
                action="FLAG_REVIEW",
                enabled=True,
            ),
        ],
    )
    saved = store.save_policy(custom)
    assert saved == custom

    reopened = ScamShieldStore(db_path)
    loaded = reopened.load_policy()
    assert loaded == custom
    assert loaded.scam_block_threshold == 0.80
    assert loaded.scam_review_threshold == 0.40
    assert loaded.spam_block_threshold == 0.85
    assert loaded.protect_verified_dlt_otps is False
    assert loaded.blocklist_senders == ["SPAMMER"]
    assert loaded.blocklist_domains == ["bad.example"]
    assert loaded.allowlist_domains == ["custom.bank.in"]
    assert len(loaded.custom_rules) == 2
    assert isinstance(loaded.custom_rules[0], CustomRule)
    assert loaded.custom_rules[0].id == custom.custom_rules[0].id
    assert loaded.custom_rules[0].category == "investment"
    assert loaded.custom_rules[1].action == "FLAG_REVIEW"

    # Saving again updates the single row rather than inserting another.
    custom.scam_block_threshold = 0.70
    reopened.save_policy(custom)
    assert ScamShieldStore(db_path).load_policy().scam_block_threshold == 0.70

    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT id, policy_json, updated_at FROM policy_state"
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == 1
        assert json.loads(rows[0][1])["scam_block_threshold"] == 0.70
        assert rows[0][2].endswith("Z")

        # Corrupt JSON and invalid policy payloads fall back to defaults.
        conn.execute(
            "UPDATE policy_state SET policy_json = ? WHERE id = 1",
            ("{not valid json",),
        )
        conn.commit()
    finally:
        conn.close()
    assert ScamShieldStore(db_path).load_policy() == PolicyConfig()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE policy_state SET policy_json = ? WHERE id = 1",
            (json.dumps({"scam_block_threshold": 5.0}),),
        )
        conn.commit()
    finally:
        conn.close()
    assert ScamShieldStore(db_path).load_policy() == PolicyConfig()

    # Saving from a fresh instance writes id=1 again cleanly.
    ScamShieldStore(db_path).save_policy(default_policy)
    assert ScamShieldStore(db_path).load_policy() == default_policy
