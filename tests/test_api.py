"""Milestone 8 & 9 API contract tests using FastAPI TestClient."""

import pytest
from fastapi.testclient import TestClient

from cipher.api import app


@pytest.fixture(scope="module")
def client():
    """TestClient as context manager so the lifespan runs and loads model & dashboard state."""
    with TestClient(app) as c:
        yield c


def test_health_endpoint(client) -> None:
    """GET /health returns status ok."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_score_valid_input_returns_expected_schema(client) -> None:
    """POST /score returns expected prediction schema and valid probabilities."""
    payload = {
        "message": "Your SBI account will be blocked. Click http://bit.ly/xyz to verify."
    }
    response = client.post("/score", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert "prediction" in data
    assert data["prediction"] in ("legit", "spam", "scam")

    assert "probabilities" in data
    probs = data["probabilities"]
    assert set(probs.keys()) == {"legit", "spam", "scam"}
    assert pytest.approx(sum(probs.values()), abs=1e-3) == 1.0

    assert "top_signals" in data
    assert isinstance(data["top_signals"], list)

    assert "latency_ms" in data
    assert isinstance(data["latency_ms"], float)
    assert data["latency_ms"] >= 0.0


def test_score_empty_string_returns_422(client) -> None:
    """POST /score with empty string or whitespace returns HTTP 422."""
    response_empty = client.post("/score", json={"message": ""})
    assert response_empty.status_code == 422

    response_whitespace = client.post("/score", json={"message": "   "})
    assert response_whitespace.status_code == 422


def test_score_oversized_payload_handled_gracefully(client) -> None:
    """POST /score with message > max length returns HTTP 422."""
    oversized_msg = "A" * 2001
    response = client.post("/score", json={"message": oversized_msg})
    assert response.status_code == 422


def test_dashboard_data_returns_expected_schema(client) -> None:
    """GET /dashboard-data returns complete expected top-level schema and correct types."""
    response = client.get("/dashboard-data")
    assert response.status_code == 200

    data = response.json()
    expected_keys = {
        "class_distribution",
        "feature_importance",
        "metrics_by_model",
        "confusion_matrix",
        "latency_percentiles",
    }
    assert set(data.keys()) == expected_keys

    # 1. Class Distribution
    dist = data["class_distribution"]
    assert set(dist.keys()) == {"real", "synthetic"}
    for src in ("real", "synthetic"):
        assert set(dist[src].keys()) == {"legit", "spam", "scam"}
        for count in dist[src].values():
            assert isinstance(count, int)

    # 2. Feature Importance
    feat_imp = data["feature_importance"]
    assert isinstance(feat_imp, list)
    assert len(feat_imp) > 0
    for item in feat_imp:
        assert "feature" in item and "importance" in item
        assert isinstance(item["feature"], str)
        assert isinstance(item["importance"], (int, float))

    # 3. Metrics by Model
    metrics = data["metrics_by_model"]
    assert set(metrics.keys()) == {"baseline", "lightgbm", "fasttext", "ensemble"}
    for m in metrics.values():
        assert set(m.keys()) == {"macro_f1", "legit_f1", "spam_f1", "scam_f1"}
        for val in m.values():
            assert isinstance(val, (int, float))

    # 4. Confusion Matrix
    cm = data["confusion_matrix"]
    assert cm["labels"] == ["legit", "spam", "scam"]
    assert len(cm["matrix"]) == 3
    assert all(len(row) == 3 for row in cm["matrix"])

    # 5. Latency Percentiles
    lat = data["latency_percentiles"]
    assert set(lat.keys()) == {"p50", "p95", "p99"}
    for p in lat.values():
        assert isinstance(p, (int, float))
