"""Milestone 7 Model tests for artifact loading, probability outputs, and inference latency."""

import time
from pathlib import Path

import pytest

from cipher.ensemble import load_ensemble

ROOT = Path(__file__).resolve().parents[1]
LGB_PATH = ROOT / "models/lightgbm.joblib"
FT_PATH = ROOT / "models/fasttext.bin"
META_PATH = ROOT / "models/meta_learner.joblib"


@pytest.fixture(scope="module")
def ensemble():
    """Load ensemble once for the entire module — avoids redundant disk I/O."""
    assert LGB_PATH.exists(), f"Missing {LGB_PATH}"
    assert FT_PATH.exists(), f"Missing {FT_PATH}"
    assert META_PATH.exists(), f"Missing {META_PATH}"
    return load_ensemble(LGB_PATH, FT_PATH, META_PATH)


# --- Artifact loading (independent assertions, shared fixture) ---


def test_lightgbm_loads_correctly(ensemble) -> None:
    """Assert LightGBM model loaded and exposes predict_proba."""
    assert ensemble.lgb_model is not None
    assert hasattr(ensemble.lgb_model, "predict_proba")


def test_fasttext_loads_correctly(ensemble) -> None:
    """Assert FastText model loaded and exposes predict."""
    assert ensemble.ft_model is not None
    assert hasattr(ensemble.ft_model, "predict")


def test_meta_learner_loads_correctly(ensemble) -> None:
    """Assert meta-learner loaded and exposes predict_proba."""
    assert ensemble.meta_learner is not None
    assert hasattr(ensemble.meta_learner, "predict_proba")


# --- Probability distribution validity ---


def test_meta_learner_output_valid_probability_distribution(ensemble) -> None:
    """Assert meta-learner probability output sums to 1.0 across 3 classes."""
    test_messages = [
        "Your SBI account will be blocked. Click http://bit.ly/xyz to verify.",
        "Hey bro, are we still meeting for lunch today?",
        "Get 50% off on your next purchase! Use code SAVE50 at checkout.",
    ]

    for msg in test_messages:
        res = ensemble.predict_single(msg)
        assert res["prediction"] in ("legit", "spam", "scam")
        probs = res["probabilities"]
        assert set(probs.keys()) == {"legit", "spam", "scam"}

        total_prob = sum(probs.values())
        assert pytest.approx(total_prob, abs=1e-3) == 1.0

        for p in probs.values():
            assert 0.0 <= p <= 1.0


# --- Output shape ---


def test_predict_single_output_shape(ensemble) -> None:
    """Assert predict_single returns dict with exactly the expected keys and types."""
    res = ensemble.predict_single("Test message for shape check")
    assert isinstance(res, dict)
    assert set(res.keys()) == {"prediction", "probabilities", "top_signals", "latency_ms"}
    assert isinstance(res["prediction"], str)
    assert isinstance(res["probabilities"], dict)
    assert isinstance(res["top_signals"], list)
    assert isinstance(res["latency_ms"], float)


# --- Edge case: empty input ---


def test_predict_single_empty_input(ensemble) -> None:
    """Assert predict_single handles empty string without crashing."""
    res = ensemble.predict_single("")
    assert res["prediction"] in ("legit", "spam", "scam")
    probs = res["probabilities"]
    assert set(probs.keys()) == {"legit", "spam", "scam"}
    assert pytest.approx(sum(probs.values()), abs=1e-3) == 1.0


# --- Latency ---


def test_inference_latency_sub_10ms_budget(ensemble) -> None:
    """Assert inference latency is < 10ms averaged over 100 calls across representative messages."""
    messages = [
        "Hey, are you free tonight?",  # short legit
        "VK-HDFCBK: URGENT your account blocked verify KYC https://bit.ly/scam OTP 123456 Rs.50000",  # long scam-like
        "FLAT 80% OFF on all electronics! Limited time offer visit www.shop.example.com now!!!",  # mid-length spam
    ]

    # Warmup
    for msg in messages:
        for _ in range(5):
            ensemble.predict_single(msg)

    n_calls = 100
    start_time = time.perf_counter()
    for i in range(n_calls):
        ensemble.predict_single(messages[i % len(messages)])
    total_time_ms = (time.perf_counter() - start_time) * 1000
    avg_latency_ms = total_time_ms / n_calls

    print(f"\nAverage inference latency: {avg_latency_ms:.2f} ms")
    assert avg_latency_ms < 10.0, f"Inference latency exceeded 10ms budget: {avg_latency_ms:.2f}ms"
