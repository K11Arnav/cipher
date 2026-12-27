"""Exercise the enterprise API against real models and an isolated SQLite store."""

import json

import pytest
from fastapi.testclient import TestClient

from cipher import api


OTP = "Your OTP is 483271 for your HDFC Bank transaction. Do not share it."
KYC = "Your SBI YONO account will be blocked. Update your PAN/KYC immediately at https://sbi-kyc.top."


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("CIPHER_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.delenv("CIPHER_API_KEY", raising=False)
    monkeypatch.delenv("CIPHER_RATE_LIMIT_RPM", raising=False)
    monkeypatch.delenv("SCAMSHIELD_DB_PATH", raising=False)
    monkeypatch.delenv("SCAMSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("SCAMSHIELD_RATE_LIMIT_RPM", raising=False)
    with TestClient(api.app) as client:
        yield client


def score(client, message, **options):
    response = client.post("/score", json={"message": message, **options})
    assert response.status_code == 200, response.text
    return response.json()


def test_enriched_score(client):
    otp = score(client, OTP, sender_id="AD-HDFCBK", tenant_id="acme")
    assert otp.keys() == {
        "prediction", "probabilities", "top_signals", "latency_ms", "verdict",
        "risk_score", "scam_category", "policy_reason", "matched_rules",
        "signal_details", "model_breakdown", "sender_analysis", "url_analysis",
        "obfuscation", "redacted_message", "pii_detected", "pii_entities", "audit_id",
    }
    assert otp["prediction"] == "legit"
    assert otp["verdict"] == "ALLOW"
    assert otp["pii_detected"] is True
    assert otp["pii_entities"] == {"OTP": 1}
    assert "<OTP>" in otp["redacted_message"]
    assert "483271" not in otp["redacted_message"]
    assert otp["audit_id"]
    assert client.get("/audit").json()["items"][0]["tenant_id"] == "acme"
    assert score(client, KYC)["verdict"] == "BLOCK"
    spoof = score(client, OTP, sender_id="AD-HDFC0K", record_audit=False)
    assert spoof["verdict"] == "BLOCK"
    assert spoof["sender_analysis"]["spoofed_target"] == "HDFCBK"
    assert spoof["audit_id"] is None
    assert client.get("/audit").json()["total"] == 2


@pytest.mark.parametrize(
    ("route", "payload"),
    [
        ("/score/batch", {"items": [{"message": OTP, "sender_id": "AD-HDFCBK"}, {"message": KYC}]}),
        ("/score/csv", {"csv_text": f'\ufeffTeXt,SeNdEr\r\n"{OTP}",AD-HDFCBK\r\n,\r\n"{KYC}",\r\n'}),
    ],
)
def test_batch_and_csv(client, route, payload):
    response = client.post(route, json={**payload, "tenant_id": "acme", "record_audit": False})
    assert response.status_code == 200, response.text
    data = response.json()
    assert [item["verdict"] for item in data["results"]] == ["ALLOW", "BLOCK"]
    assert all(item["audit_id"] is None for item in data["results"])
    summary = data["summary"]
    assert summary["total"] == 2
    assert summary["verdict_counts"] == {"ALLOW": 1, "FLAG_REVIEW": 0, "BLOCK": 1}
    assert sum(summary["prediction_counts"].values()) == 2
    assert summary["avg_latency_ms"] >= 0
    assert summary["total_latency_ms"] >= 0
    assert client.get("/audit").json()["total"] == 0


def test_batch_validation(client):
    for items in ([], [{"message": " "}], [{"message": "x" * 2001}], [{"message": "hi"}] * 501):
        assert client.post("/score/batch", json={"items": items}).status_code == 422


def test_csv_validation(client):
    for csv_text in (
        "", "other\nhello", "message\n", "sms,sender\n  ,AD-HDFCBK", 'sms\n"unfinished',
        "message\n" + "x" * 2001, "message\n" + "hello\n" * 501,
    ):
        assert client.post("/score/csv", json={"csv_text": csv_text}).status_code == 422


def test_audit_review_and_feedback(client):
    otp = score(client, OTP, sender_id="AD-HDFCBK")
    scam = score(client, KYC)
    rule = client.post("/rules", json={
        "name": "Analyst review", "pattern": "meeting", "match_type": "keyword", "action": "FLAG_REVIEW",
    })
    assert rule.status_code == 201
    review = score(client, "The meeting is tomorrow.")
    audit = client.get("/audit", params={
        "verdict": "BLOCK", "prediction": scam["prediction"], "search": "YONO", "limit": 1,
    }).json()
    assert audit["total"] == 1
    assert audit["items"][0]["id"] == scam["audit_id"]
    assert client.get("/audit", params={"search": "AD-HDFCBK"}).json()["items"][0]["id"] == otp["audit_id"]
    assert client.get("/audit", params={"offset": 1, "limit": 1}).json()["items"][0]["id"] == scam["audit_id"]
    assert client.get("/audit", params={"offset": -1}).status_code == 422
    assert client.get("/audit", params={"limit": 201}).status_code == 422
    assert client.get("/review-queue", params={"limit": 0}).status_code == 422
    queue = client.get("/review-queue", params={"limit": 1}).json()
    assert queue["total"] == 1
    assert queue["items"][0]["id"] == review["audit_id"]

    feedback = {"correct_label": "legit", "original_prediction": "scam"}
    raw = client.post("/feedback", json={**feedback, "message": OTP, "sender_id": "+919812345678"})
    assert raw.status_code == 200
    assert raw.json()["redacted_message"] == otp["redacted_message"]
    assert raw.json()["sender_id"] == "<PHONE>"
    linked = client.post("/feedback", json={**feedback, "audit_id": review["audit_id"]})
    assert linked.status_code == 200
    assert linked.json()["redacted_message"] == review["redacted_message"]
    assert all(item["id"] != review["audit_id"] for item in client.get("/review-queue").json()["items"])
    assert client.post("/feedback", json={**feedback, "audit_id": "missing"}).status_code == 422
    assert client.post("/feedback", json={**feedback, "correct_label": "unknown"}).status_code == 422
    assert client.get("/feedback", params={"limit": 501}).status_code == 422
    listed = client.get("/feedback").json()
    assert listed["total"] == 2
    assert [item["id"] for item in listed["items"]] == [linked.json()["id"], raw.json()["id"]]
    export = client.get("/feedback/export")
    assert export.headers["content-type"] == "application/x-ndjson"
    assert export.headers["content-disposition"] == 'attachment; filename="cipher_feedback.jsonl"'
    records = [json.loads(line) for line in export.text.splitlines()]
    assert [record["text"] for record in records] == [otp["redacted_message"], review["redacted_message"]]
    assert all(record["label"] == "legit" for record in records)


def test_policy_live_update_and_validation(client):
    policy = client.get("/policy").json()
    invalid = {**policy, "scam_review_threshold": 0.80, "scam_block_threshold": 0.70}
    assert client.put("/policy", json=invalid).status_code == 422
    assert client.get("/policy").json() == policy
    assert score(client, OTP, sender_id="AD-HDFCBK")["verdict"] == "ALLOW"
    updated = client.put("/policy", json={**policy, "blocklist_senders": ["HDFCBK"]})
    assert updated.status_code == 200
    assert updated.json()["blocklist_senders"] == ["HDFCBK"]
    assert score(client, OTP, sender_id="AD-HDFCBK")["verdict"] == "BLOCK"


def test_rule_lifecycle(client):
    assert client.get("/rules").json() == {"rules": []}
    payload = {"name": "Block phrase", "match_type": "regex", "pattern": "[(]", "action": "BLOCK"}
    assert client.post("/rules", json={**payload, "pattern": "["}).status_code == 422
    message = OTP + " (Bank alert)"
    assert score(client, message, sender_id="AD-HDFCBK")["verdict"] == "ALLOW"
    created = client.post("/rules", json=payload)
    assert created.status_code == 201
    rule = created.json()
    path = f"/rules/{rule['id']}"
    assert client.get("/rules").json() == {"rules": [rule]}
    blocked = score(client, message, sender_id="AD-HDFCBK")
    assert blocked["verdict"] == "BLOCK"
    assert rule["id"] in blocked["matched_rules"]
    assert client.patch(path, json={"pattern": "["}).status_code == 422
    assert client.patch(path, json={"enabled": None}).status_code == 422
    assert client.get("/rules").json() == {"rules": [rule]}
    changed = client.patch(path, json={"enabled": False, "name": "Disabled phrase"})
    assert changed.json() == {**rule, "enabled": False, "name": "Disabled phrase"}
    assert score(client, message, sender_id="AD-HDFCBK")["verdict"] == "ALLOW"
    assert client.delete(path).json() == {"deleted": rule["id"]}
    assert client.get("/rules").json() == {"rules": []}
    assert client.patch(path, json={"enabled": True}).status_code == 404
    assert client.delete(path).status_code == 404


def test_operations_endpoints(client, monkeypatch, tmp_path):
    score(client, OTP, sender_id="AD-HDFCBK")
    ops = client.get("/ops/summary").json()
    assert ops["total_scored"] == 1
    assert ops["verdict_counts"]["ALLOW"] == 1
    health = client.get("/health/details").json()
    assert health.pop("uptime_seconds") >= 0
    assert health == {
        "status": "ok", "models_loaded": True, "db_path": str(tmp_path / "test.db"),
        "policy_rules_count": 0, "total_scored": 1,
    }
    metrics = client.get("/metrics")
    assert metrics.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert "cipher_scored_total 1\n" in metrics.text
    assert 'cipher_verdict_total{verdict="ALLOW"} 1\n' in metrics.text
    assert 'cipher_prediction_total{label="legit"} 1\n' in metrics.text
    for name in (
        "review_queue_size", "feedback_total", "false_positives_total",
        "false_negatives_total", "latency_avg_ms", "latency_p95_ms",
    ):
        assert f"\ncipher_{name} " in metrics.text
    benchmark = client.get("/benchmark")
    assert benchmark.status_code == 200
    payload = benchmark.json()
    core = {k: v for k, v in payload.items() if k not in ("external_benchmarks", "trained_models")}
    core_expected = json.loads((api.RESULTS_DIR / "benchmark_metrics.json").read_text())
    assert core == core_expected, f"core diff: {set(core) ^ set(core_expected)}"
    if "external_benchmarks" in payload:
        assert payload["external_benchmarks"]["datasets"]
    if "trained_models" in payload:
        tm = payload["trained_models"]
        assert tm["email"]["accuracy"] > 0
        assert tm["url"]["accuracy"] > 0
    monkeypatch.setattr(api, "RESULTS_DIR", tmp_path)
    assert client.get("/benchmark").status_code == 404


def test_api_key(monkeypatch, tmp_path):
    monkeypatch.setenv("CIPHER_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("CIPHER_API_KEY", "test-key")
    monkeypatch.delenv("CIPHER_RATE_LIMIT_RPM", raising=False)
    with TestClient(api.app) as client:
        assert client.get("/health/details").status_code == 401
        assert client.get("/ops/summary", headers={"X-API-Key": "wrong"}).status_code == 401
        assert client.get("/ops/summary", headers={"X-API-Key": "test-key"}).status_code == 200
        for path in ("/health", "/docs", "/openapi.json", "/redoc"):
            assert client.get(path).status_code == 200
        preflight = client.options("/score", headers={
            "Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-API-Key",
        })
        assert preflight.status_code == 200
        assert preflight.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


def test_rate_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("CIPHER_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("CIPHER_RATE_LIMIT_RPM", "3")
    monkeypatch.delenv("CIPHER_API_KEY", raising=False)
    with TestClient(api.app) as client:
        for _ in range(3):
            assert client.get("/ops/summary").status_code == 200
            assert client.get("/health").status_code == 200
        assert client.get("/ops/summary").status_code == 429
        assert client.get("/health").status_code == 200
