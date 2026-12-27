"""Link checks are deterministic and require no network access."""

import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from cipher import api
from cipher.links import load_phishing_urls
from cipher.threat_intel import analyze_urls


@pytest.mark.parametrize(
    ("url", "signal"),
    [
        ("https://paypal.com@billing.example/login", "url_userinfo"),
        ("https://paypaI.com/login", "url_lookalike"),
        ("paypаl.com", "url_lookalike"),  # Cyrillic a
        ("https://xn--paypl-7ve.com", "url_lookalike"),
        ("https://micros0ft.example", "url_lookalike"),
        ("https://google.com.evil.example", "brand_impersonation_domain"),
        ("hxxps://sbi-kyc[.]top/login", "brand_impersonation_domain"),
        ("https://secure.microsoft-login.example/sign-in", "brand_impersonation_domain"),
        ("https://ex.org/?next=https%3A%2F%2FpaypaI.com%2Flogin", "url_dangerous_redirect"),
        ("https://paypal.com/?url=//paypal-fake.example", "url_dangerous_redirect"),
        ("https://%70aypal-billing.example", "brand_impersonation_domain"),
    ],
)
def test_scam_links(url, signal):
    with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup")):
        (result,) = analyze_urls(url).links
    assert result.verdict == "LIKELY_SCAM"
    assert signal in result.signals


@pytest.mark.parametrize(
    ("url", "verdict", "signal"),
    [
        ("https://bit.ly/xyz", "UNKNOWN", "url_shortened"),
        ("https://192.0.2.1/login", "SUSPICIOUS", "url_ip_literal"),
        ("https://[::1]", "SUSPICIOUS", "url_ip_literal"),
        ("https://foo.example/app%2Eapk?source=chat", "SUSPICIOUS", "url_download"),
        ("http://example.org/signin", "SUSPICIOUS", "url_sensitive_http"),
        ("https://secure-login.example", "SUSPICIOUS", "url_login_lure"),
        ("https://bücher.de", "SUSPICIOUS", "url_punycode"),
        ("https://example.org?next=https://other.example", "SUSPICIOUS", "url_redirect"),
        ("https://foo.com:badport/login", "UNKNOWN", "url_invalid"),
    ],
)
def test_inconclusive_links(url, verdict, signal):
    report = analyze_urls(url)
    assert report.only_links
    assert report.links[0].verdict == verdict
    assert signal in report.links[0].signals


@pytest.mark.parametrize(
    "url",
    [
        "www.paypal.com",
        "https://netbanking.hdfcbank.com/",
        "https://google.co.in/",
        "https://example.org/q?search=paypal",
        "github.com",
        "https://apple.com/account",
    ],
)
def test_no_obvious_risk(url):
    (result,) = analyze_urls(url).links
    assert result.verdict == "NO_OBVIOUS_RISK"
    assert result.signals == []


def test_multiple_independent_links_and_domain_lists():
    report = analyze_urls("Compare https://paypal.com and https://example.org to https://sbi-kyc.top.")
    assert not report.only_links
    assert [item.verdict for item in report.links] == [
        "NO_OBVIOUS_RISK",
        "NO_OBVIOUS_RISK",
        "LIKELY_SCAM",
    ]
    report = analyze_urls(
        "sub.example.org", allowlist_domains={"example.org"}, blocklist_domains={"example.org"}
    )
    assert report.links[0].signals == ["blocklisted_domain"]
    assert analyze_urls("me@example.org").links == []


@pytest.fixture
def client(monkeypatch, tmp_path):
    feed = tmp_path / "phishing.txt"
    feed.write_text("# URL snapshot\nhttps://shared.example/p?target=campaign\n")
    monkeypatch.setenv("CIPHER_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("CIPHER_PHISHING_URLS", str(feed))
    monkeypatch.setenv("CIPHER_API_KEY", "test")
    monkeypatch.setenv("CIPHER_RATE_LIMIT_RPM", "0")
    with TestClient(api.app) as c:
        yield c


def test_single_link_privacy_and_policy(client):
    url = "https://user:secret@foo.example/private?token=hidden"
    assert client.post("/score/link", json={"url": url}).status_code == 401
    client.headers["X-API-Key"] = "test"
    result = client.post("/score/link", json={"url": url}).json()
    assert result["domain"] == "foo.example"
    assert result["verdict"] == "LIKELY_SCAM"
    assert all(s not in json.dumps(result) for s in ["secret", "hidden", "private"])
    policy = client.get("/policy").json()
    policy["blocklist_domains"] = ["bad.example"]
    assert client.put("/policy", json=policy).status_code == 200
    assert client.post("/score/link", json={"url": "bad.example"}).json()["signals"] == [
        "blocklisted_domain"
    ]
    assert client.get("/audit").json()["total"] == 0


def test_link_validation(client):
    client.headers["X-API-Key"] = "test"
    for url in (
        "",
        "missing",
        "https://",
        "ftp://example.org",
        "file:///tmp/test",
        "https://example.org bad.test",
        "http://foo.example:99999",
        "bob@example.org",
    ):
        assert client.post("/score/link", json={"url": url}).status_code == 422


def test_exact_url_list_and_batch_parity(client):
    client.headers["X-API-Key"] = "test"
    known = "https://SHARED.example:443/p?target=campaign#anchor"
    other = "https://shared.example/p?target=other"
    check = client.post("/score/link", json={"url": known}).json()
    assert check["signals"] == ["url_feed_match"]
    assert client.post("/score/link", json={"url": other}).json()["signals"] == []
    batch = client.post(
        "/score/batch",
        json={
            "items": [{"message": "Open " + known}, {"message": "bit.ly/unknown"}],
            "record_audit": False,
        },
    ).json()["results"]
    assert batch[0]["url_analysis"]["links"] == [check]
    assert batch[0]["verdict"] == "BLOCK"
    assert batch[1]["verdict"] != "ALLOW"


def test_invalid_feed_line_reports_number_only(tmp_path):
    path = tmp_path / "bad.txt"
    path.write_text("# comment\nsecret contents")
    with pytest.raises(ValueError, match="line 2") as error:
        load_phishing_urls(str(path))
    assert "secret" not in str(error.value)
