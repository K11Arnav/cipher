"""Email and URL model endpoints (models trained by scripts/train_email_url.py)."""

import pytest
from fastapi.testclient import TestClient

from cipher import api
from cipher.url_model import FEATURE_NAMES, url_features

SPAM_EMAIL = {
    "subject": "CONGRATULATIONS! You won a free prize",
    "text": (
        "Dear winner, you have been selected to receive a FREE cash prize of $1,000,000! "
        "Click here now to claim your lottery winnings. Act now, limited offer, "
        "send your bank account details to collect your money."
    ),
}
LEGIT_EMAIL = {
    "subject": "Meeting notes from Tuesday",
    "text": (
        "Hi team, attached are the notes from Tuesday's planning meeting. "
        "Action items: Priya to update the roadmap, Marco to review the budget. "
        "Let me know if anything is unclear. Thanks!"
    ),
}


@pytest.fixture(scope="module")
def client():
    with TestClient(api.app) as test_client:
        yield test_client


def test_url_features_are_stable_and_string_only():
    feats = url_features("https://login-hdfc-secure.top/verify?id=42")
    assert list(feats) == FEATURE_NAMES
    assert feats["suspicious_tld"] == 1.0 and feats["suspicious_word_count"] >= 2
    assert url_features("https://www.google.com/")["suspicious_tld"] == 0.0


def test_email_endpoint_spam_and_legit(client):
    spam = client.post("/score/email", json=SPAM_EMAIL)
    assert spam.status_code == 200, spam.text
    assert spam.json()["prediction"] == "spam"
    assert spam.json()["spam_probability"] > 0.5

    legit = client.post("/score/email", json=LEGIT_EMAIL)
    assert legit.status_code == 200
    assert legit.json()["prediction"] == "legit"


def test_url_endpoint_combines_heuristic_and_model(client):
    phish = client.post("/score/url", json={"url": "https://hdfc-secure.top/login/verify?account=blocked"})
    assert phish.status_code == 200, phish.text
    body = phish.json()
    assert body["heuristic_verdict"] in {"LIKELY_SCAM", "SUSPICIOUS"}
    assert body["model_phishing_probability"] is not None

    legit = client.post("/score/url", json={"url": "https://www.google.com/search?q=cipher"})
    assert legit.status_code == 200
    assert legit.json()["model_phishing_probability"] < 0.5

    assert client.post("/score/url", json={"url": "not a url"}).status_code == 422


def test_benchmark_includes_trained_models(client):
    payload = client.get("/benchmark").json()
    trained = payload["trained_models"]
    assert trained["email"]["accuracy"] > 0.9
    assert trained["url"]["scam_recall"] > 0.9
