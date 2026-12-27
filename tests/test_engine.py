from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from cipher.engine import ScamShieldEngine
from cipher.ensemble import EnsemblePredictor, load_ensemble
from cipher.policy import CustomRule
from cipher.storage import ScamShieldStore

ROOT = Path(__file__).resolve().parents[1]
OTP = "Your OTP is 482915 for your HDFC Bank card. Do not share OTP with anyone."
PROMO = "Weekend sale! 50% off shoes. Use code SAVE50. Shop now."
KYC = "Your account is suspended. Update your KYC immediately at https://verify-account.example/login."
EVASION = "URG3NT: Yоur H D F C a/c is bl0cked. V3rify K Y C at hdfc-verify.example."
RESULT_KEYS = {
    "prediction", "probabilities", "top_signals", "latency_ms", "verdict", "risk_score",
    "scam_category", "policy_reason", "matched_rules", "signal_details", "model_breakdown",
    "sender_analysis", "url_analysis", "obfuscation", "redacted_message",
    "pii_detected", "pii_entities", "audit_id",
}


@pytest.fixture(scope="module")
def ensemble() -> EnsemblePredictor:
    return load_ensemble(
        ROOT / "models/lightgbm.joblib", ROOT / "models/fasttext.bin", ROOT / "models/meta_learner.joblib",
    )


@pytest.fixture
def engine(ensemble: EnsemblePredictor, tmp_path: Path) -> ScamShieldEngine:
    return ScamShieldEngine(ensemble, ScamShieldStore(tmp_path / "audit.sqlite"))


def test_legit_otp(engine: ScamShieldEngine) -> None:
    result = engine.score(OTP, sender_id="VK-HDFCBK", record_audit=False)
    assert result.keys() == RESULT_KEYS
    assert result["prediction"] == "legit"
    assert result["verdict"] == "ALLOW"
    assert result["probabilities"]["legit"] >= 0.92
    assert result["probabilities"]["scam"] <= 0.02
    assert result["pii_detected"]
    assert result["pii_entities"] == {"OTP": 1}
    assert "<OTP>" in result["redacted_message"]
    assert "482915" not in result["redacted_message"]
    assert result["audit_id"] is None
    assert engine.store.get_ops_summary()["total_scored"] == 0


@pytest.mark.parametrize(
    ("message", "sender", "signal_id"),
    [
        (KYC, None, "kyc_account_phishing"),
        ("Cashback available. Enter UPI PIN to receive it.", None, "upi_pin_collect_fraud"),
        ("Your parcel is on hold. Pay the customs fee at https://parcel-check.example.",
         None, "delivery_smishing"),
        ("Part-time job. Earn INR 4000 daily for simple tasks. Contact us on WhatsApp.",
         None, "job_task_scam"),
        (EVASION, None, "adversarial_obfuscation"),
        ("Your card is ready for pickup.", "AD-HDFC0K", "spoofed_sender"),
    ],
)
def test_scam_signals(
    engine: ScamShieldEngine, message: str, sender: str | None, signal_id: str,
) -> None:
    result = engine.score(message, sender_id=sender, record_audit=False)
    assert result["prediction"] == "scam"
    assert result["verdict"] == "BLOCK"
    assert result["probabilities"]["scam"] >= 0.65
    assert sum(result["probabilities"].values()) == pytest.approx(1)
    assert 0 <= result["risk_score"] <= 100
    signal = next(detail for detail in result["signal_details"] if detail["id"] == signal_id)
    assert signal.keys() == {"id", "label", "category", "severity", "evidence", "score_impact"}
    assert signal["evidence"] and signal["score_impact"] > 0
    assert signal_id in result["top_signals"]
    assert result["model_breakdown"]["hybrid_final"] == result["probabilities"]


def test_ensemble_receives_deobfuscated_message(engine: ScamShieldEngine) -> None:
    with patch.object(
        engine.ensemble, "predict_components", wraps=engine.ensemble.predict_components,
    ) as predict:
        result = engine.score(EVASION, record_audit=False)
    predict.assert_called_once_with(result["obfuscation"]["deobfuscated_text"])
    assert result["obfuscation"]["deobfuscated_text"] != EVASION
    assert "homoglyph_substitution" in result["obfuscation"]["techniques"]


def test_promo_stays_spam(engine: ScamShieldEngine) -> None:
    result = engine.score(PROMO, sender_id="VK-HDFCBK", record_audit=False)
    assert result["prediction"] == "spam"
    assert result["scam_category"] == "promotional_spam"


@pytest.mark.parametrize("override", ["keyword", "domain", "sender"])
def test_policy_hot_reload(engine: ScamShieldEngine, override: str) -> None:
    message = "The meeting starts at noon. Agenda: https://meeting.example/agenda"
    sender = "VK-HDFCBK"
    assert engine.score(message, sender, record_audit=False)["verdict"] == "ALLOW"
    policy = engine.get_policy()
    if override == "keyword":
        rule = CustomRule(name="Block agenda", match_type="keyword", pattern="agenda", action="BLOCK")
        policy.custom_rules.append(rule)
        expected_rule = rule.id
    elif override == "domain":
        policy.blocklist_domains.append("meeting.example")
        expected_rule = "blocklist_domain:meeting.example"
    else:
        policy.blocklist_senders.append(sender)
        expected_rule = "blocklist_sender"

    saved = engine.update_policy(policy)
    assert engine.store.load_policy() == saved == engine.get_policy()
    result = engine.score(message, sender, record_audit=False)
    assert result["verdict"] == "BLOCK"
    assert expected_rule in result["matched_rules"]
    assert result["risk_score"] >= 90


def test_batch_matches_single(engine: ScamShieldEngine) -> None:
    items: list[dict[str, Any]] = [
        {"message": OTP, "sender_id": "VK-HDFCBK"}, {"message": EVASION}, {"message": PROMO},
    ]
    batch = engine.score_batch(items, tenant_id="team", record_audit=False)
    assert batch["summary"]["total"] == 3
    assert batch["summary"]["prediction_counts"] == {"legit": 1, "spam": 1, "scam": 1}
    assert sum(batch["summary"]["verdict_counts"].values()) == 3
    for item, result in zip(items, batch["results"], strict=True):
        expected = engine.score(**item, record_audit=False)
        assert {key: result[key] for key in RESULT_KEYS - {"latency_ms"}} == {
            key: expected[key] for key in RESULT_KEYS - {"latency_ms"}
        }
    assert engine.score_batch([])["results"] == []


def test_component_paths_preserve_legacy_predictions(ensemble: EnsemblePredictor) -> None:
    messages = [OTP, KYC, "VK-HDFCBK: Meeting today", "+919812345678: Meeting tomorrow", ""]
    batch = ensemble.predict_components_batch(messages)
    for message, components in zip(messages, batch, strict=True):
        assert ensemble.predict_components(message) == components
        legacy = ensemble.predict_single(message)
        assert legacy.keys() == {"prediction", "probabilities", "top_signals", "latency_ms"}
        assert legacy["prediction"] == components["prediction"]
        assert legacy["probabilities"] == components["probabilities"]
        assert legacy["top_signals"] == components["top_signals"]


def test_audit_persists_redacted_message(engine: ScamShieldEngine) -> None:
    message = OTP + " PAN ABCDE1234F. Phone +919812345678."
    result = engine.score_batch(
        [{"message": message, "sender_id": "+919812345678"}], tenant_id="tenant-a",
    )["results"][0]
    entry = engine.store.get_audit_entry(result["audit_id"])
    assert entry is not None
    assert entry["tenant_id"] == "tenant-a"
    assert entry["message_hash"] == hashlib.sha256(message.encode()).hexdigest()
    assert entry["redacted_message"] == result["redacted_message"]
    assert entry["pii_redacted"] == {"OTP": 1, "PAN": 1, "PHONE": 1}
    for sensitive in ("482915", "ABCDE1234F", "9812345678"):
        assert sensitive not in json.dumps(entry)


def test_average_latency_under_10ms(engine: ScamShieldEngine) -> None:
    messages = (OTP, PROMO, KYC, EVASION)
    for message in messages:
        engine.score(message, record_audit=False)
    started = time.perf_counter()
    for message in messages * 25:
        engine.score(message, record_audit=False)
    assert (time.perf_counter() - started) * 1000 / 100 < 10
