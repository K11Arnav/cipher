"""End-to-end verification script for Cipher containers."""

import json
import urllib.request

API_URL = "http://localhost:8000"
DASHBOARD_URL = "http://localhost:5173"


def test_health() -> None:
    req = urllib.request.Request(f"{API_URL}/health")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        assert data == {"status": "ok"}
    print("✅ GET /health passed (HTTP 200)")


def test_score() -> None:
    payload = json.dumps({
        "message": "Your SBI account will be blocked. Click http://bit.ly/xyz to verify."
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{API_URL}/score", data=payload, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        assert data["prediction"] in ("legit", "spam", "scam")
        assert "probabilities" in data
        assert "top_signals" in data
        assert "latency_ms" in data
    print(f"✅ POST /score passed (HTTP 200: prediction={data['prediction']})")


def test_dashboard_data() -> None:
    req = urllib.request.Request(
        f"{API_URL}/dashboard-data", headers={"Origin": DASHBOARD_URL}
    )
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode())
        assert "class_distribution" in data
        assert "confusion_matrix" in data
        assert "metrics_by_model" in data
    print("✅ GET /dashboard-data passed (HTTP 200)")


def test_dashboard_ui() -> None:
    req = urllib.request.Request(DASHBOARD_URL)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        html = resp.read().decode()
        assert "<!doctype html>" in html.lower()
    print("✅ React Dashboard UI served (HTTP 200)")


def main() -> None:
    print("==================================================")
    print("🛡️  Running Cipher Stack Verification")
    print("==================================================")
    test_health()
    test_score()
    test_dashboard_data()
    test_dashboard_ui()
    print("==================================================")
    print("🎉 ALL STACK VERIFICATION TESTS PASSED SUCCESSFULLY!")
    print("==================================================")


if __name__ == "__main__":
    main()
