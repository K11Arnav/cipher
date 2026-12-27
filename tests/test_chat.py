"""Exercise real Cipher scores with simulated provider transports. No external sends."""

import asyncio
import hmac
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from cipher import api
from cipher.chat import sms, telegram, whatsapp
from cipher.chat.delivery import Receipts, RetryDelivery
from cipher.chat.replies import HELP, NO_TEXT, PRIVACY, UNAVAILABLE, reply

KYC = "Your SBI YONO account will be blocked. Update your PAN/KYC immediately at https://sbi-kyc.top."
OTP = "Your OTP is 483271 for your HDFC Bank transaction. Do not share it."
TOKEN = "123:example"


@pytest.fixture
def service(monkeypatch, tmp_path):
    monkeypatch.setenv("CIPHER_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("CIPHER_CHAT_RECEIPTS", str(tmp_path / "receipts.db"))
    monkeypatch.setenv("CIPHER_CHAT_API_URL", "http://local.test")
    monkeypatch.setenv("CIPHER_API_KEY", "internal")
    monkeypatch.setenv("CIPHER_RATE_LIMIT_RPM", "0")
    monkeypatch.setenv("CIPHER_WHATSAPP_PHONE_ID", "987")
    monkeypatch.setenv("CIPHER_WHATSAPP_GRAPH_VERSION", "v25.0")
    monkeypatch.setenv("CIPHER_WHATSAPP_APP_SECRET", "signature-secret")
    monkeypatch.setenv("CIPHER_WHATSAPP_VERIFY_TOKEN", "verify-secret")
    monkeypatch.setenv("CIPHER_WHATSAPP_ACCESS_TOKEN", "access-secret")
    monkeypatch.setenv("CIPHER_TWILIO_AUTH_TOKEN", "twilio-auth")
    monkeypatch.setenv("CIPHER_TWILIO_PHONE_NUMBER", "+15550001111")
    monkeypatch.setenv("CIPHER_SMS_WEBHOOK_URL", "https://example.test")
    with TestClient(api.app) as cipher:
        state = SimpleNamespace(sent=[], scored=[], failed=set(), status=200, updates=[])

        def transport(request):
            if str(request.url) == f"https://api.telegram.org/bot{TOKEN}/getMe":
                return httpx.Response(200, json={"ok": True, "result": {"username": "ExampleBot"}})
            data = json.loads(request.content)
            if request.url.host == "local.test":
                assert request.url.path == "/score"
                assert request.headers["X-API-Key"] == "internal"
                assert "authorization" not in request.headers
                assert set(data) == {"message", "record_audit"}
                assert data["record_audit"] is False
                state.scored.append(data["message"])
                if state.status != 200:
                    return httpx.Response(state.status)
                res = cipher.post("/score", json=data, headers={"X-API-Key": "internal"})
                return httpx.Response(res.status_code, content=res.content)
            assert "X-API-Key" not in request.headers
            if request.url.host == "api.telegram.org":
                if request.url.path.endswith("/getUpdates"):
                    state.updates.append(data)
                    if len(state.updates) == 1:
                        return httpx.Response(200, json={"ok": True, "result": [update(KYC)]})
                    return httpx.Response(409)
                assert request.url.path == f"/bot{TOKEN}/sendMessage"
                assert data["link_preview_options"]["is_disabled"]
                state.sent.append(data)
                return httpx.Response(200, json={"ok": True})
            assert str(request.url) == "https://graph.facebook.com/v25.0/987/messages"
            assert request.headers["Authorization"] == "Bearer access-secret"
            assert not data["text"]["preview_url"]
            if data["context"]["message_id"] in state.failed:
                return httpx.Response(503)
            state.sent.append(data)
            return httpx.Response(200, json={"messages": [{"id": "sent"}]})

        state.client = httpx.AsyncClient(transport=httpx.MockTransport(transport))
        state.receipts = Receipts()
        yield state
        asyncio.run(state.client.aclose())
        assert cipher.get("/audit", headers={"X-API-Key": "internal"}).json()["total"] == 0


def update(text, update_id=17, chat_type="private", **extra):
    return {
        "update_id": update_id,
        "message": {
            "message_id": 29,
            "chat": {"id": 42, "type": chat_type},
            "from": {"id": 42, "is_bot": False},
            "forward_origin": {"type": "hidden_user", "sender_user_name": "Someone"},
            "text": text,
            **extra,
        },
    }


def send_tg(service, event):
    asyncio.run(telegram.handle(service.client, service.receipts, TOKEN, event))


def test_telegram_poll_offset_after_success(service, monkeypatch):
    monkeypatch.setenv("CIPHER_TELEGRAM_TOKEN", TOKEN)
    monkeypatch.setattr(telegram.httpx, "AsyncClient", lambda **kwargs: service.client)
    with pytest.raises(SystemExit, match="webhook"):
        asyncio.run(telegram.run())
    assert [u["offset"] for u in service.updates] == [0, 18]
    assert len(service.sent) == 1


def test_telegram_forward_and_duplicate(service):
    send_tg(service, update(KYC))
    service.receipts = Receipts()
    send_tg(service, update(KYC))
    assert service.scored == [KYC]
    (result,) = service.sent
    assert result["chat_id"] == 42 and result["reply_parameters"]["message_id"] == 29
    assert "Likely scam" in result["text"] and "unofficial domain" in result["text"]
    assert "bank's app" in result["text"]
    assert "sbi-kyc.top" not in result["text"]
    assert b"sbi-kyc" not in service.receipts.path.read_bytes()


def test_telegram_hidden_url_and_groups(service):
    send_tg(service, update(KYC, chat_type="group"))
    send_tg(service, update("Hello", **{"from": {"is_bot": True}}))
    assert not service.sent
    send_tg(
        service, update("Visit bank", entities=[{"type": "text_link", "url": "https://sbi-kyc.top"}])
    )
    assert service.scored == ["Visit bank\nhttps://sbi-kyc.top"]
    assert "unofficial domain" in service.sent[0]["text"]


def test_help_privacy_limits_and_unavailable(service):
    for text, expected in [
        ("/start", HELP),
        ("/privacy", PRIVACY),
        ("", NO_TEXT),
        ("a" * 2001, "2,000"),
    ]:
        assert expected in asyncio.run(reply(service.client, text))
    assert not service.scored
    service.status = 503
    assert asyncio.run(reply(service.client, KYC)) == UNAVAILABLE


def test_legit_otp_no_echo(service):
    answer = asyncio.run(reply(service.client, OTP))
    assert "No clear scam" in answer and "483271" not in answer
    assert "Never share" in answer and "safe" not in answer.lower()


def test_lease_release_on_failure(service):
    with pytest.raises(RuntimeError), service.receipts.claim("msg") as first:
        assert first
        with pytest.raises(RetryDelivery), service.receipts.claim("msg"):
            pytest.fail("concurrent duplicate")
        raise RuntimeError("send failed")
    with service.receipts.claim("msg") as retry:
        assert retry


@pytest.fixture
def wa(service):
    with TestClient(whatsapp.app) as client:
        whatsapp.app.state.client = service.client
        yield client


PATH = "/webhooks/whatsapp"


def webhook(client, messages, phone_id="987", bad_signature=False):
    raw = json.dumps(
        {
            "object": "whatsapp_business_account",
            "entry": [
                {
                    "changes": [
                        {
                            "field": "messages",
                            "value": {
                                "metadata": {"phone_number_id": phone_id},
                                "messages": messages,
                                "statuses": [{"status": "delivered"}],
                            },
                        }
                    ]
                }
            ],
        }
    ).encode()
    digest = hmac.digest(b"signature-secret", raw, "sha256").hex()
    return client.post(
        PATH,
        content=raw + (b" " if bad_signature else b""),
        headers={"X-Hub-Signature-256": f"sha256={digest}"},
    )


def incoming(key="1"):
    return {
        "id": key,
        "context": {"forwarded": True, "from": "0000"},
        "from": "919999999999",
        "type": "text",
        "text": {"body": KYC},
    }


def test_verify_and_isolation(wa):
    query = {"hub.mode": "subscribe", "hub.challenge": "00124", "hub.verify_token": "verify-secret"}
    assert wa.get(PATH, params=query).text == "00124"
    query["hub.verify_token"] = "wrong"
    assert wa.get(PATH, params=query).status_code == 403
    assert wa.get("/audit").status_code == 404
    assert wa.post(PATH, json={}).status_code == 403


def test_whatsapp_auth_routing_and_status(wa, service):
    assert webhook(wa, [incoming()], bad_signature=True).status_code == 403
    assert webhook(wa, [incoming()], phone_id="123").status_code == 200
    assert webhook(wa, []).status_code == 200
    assert webhook(wa, [{**incoming(), "group_id": "group"}]).status_code == 200
    assert not service.sent and not service.scored


def test_whatsapp_batch_partial_retry(wa, service):
    service.failed.add("2")
    messages = [incoming("2"), incoming("1")]
    assert webhook(wa, messages).status_code == 503
    service.failed.clear()
    assert webhook(wa, messages).status_code == 200
    assert webhook(wa, messages).status_code == 200
    assert [item["context"]["message_id"] for item in service.sent] == ["1", "2"]
    for item in service.sent:
        assert item["to"] == "919999999999"
        assert "Likely scam" in item["text"]["body"]


def test_whatsapp_caption_only_and_missing_number(wa, service):
    messages = [
        {"id": "x", "from_user_id": "US.123", "type": "image", "image": {"caption": KYC}},
        {"id": "y", "from": "1234", "type": "audio"},
    ]
    assert webhook(wa, messages).status_code == 200
    assert service.sent[0]["recipient"] == "US.123"
    assert service.sent[0]["text"]["body"].startswith("Caption only")
    assert service.sent[1]["text"]["body"] == NO_TEXT
    assert service.scored == [KYC]


@pytest.mark.parametrize(
    ("message", "reason", "advice"),
    [
        (
            "Hi Mum, this is my new number. I lost my phone. Can you transfer money to my friend?",
            "changed phone",
            "old number",
        ),
        ("I sent it to you by mistake. Forward me the 6-digit code.", "private code", "Never share"),
    ],
)
def test_chat_impersonation(service, message, reason, advice):
    answer = asyncio.run(reply(service.client, message))
    assert answer.startswith("Likely scam")
    assert reason in answer and advice in answer


@pytest.mark.parametrize(
    "message",
    [
        "Hi Mum! This is my new number. See you for dinner.",
        "I lost my phone. Don't transfer money to anyone.",
        "Your verification code is 310509. Never forward the verification code.",
        "Please send me the discount code.",
    ],
)
def test_benign_chat_patterns(message):
    from cipher.threat_intel import analyze_message_threats

    assert not {"credential_harvest", "changed_number_payment"}.intersection(
        signal.id for signal in analyze_message_threats(message).signals
    )


def test_telegram_disguised_label(service):
    display = "https://www.paypal.com"
    send_tg(
        service,
        update(
            "🔎 " + display,
            entities=[
                {
                    "type": "text_link",
                    "offset": 3,
                    "length": len(display),
                    "url": "https://example.org/private",
                }
            ],
        ),
    )
    answer = service.sent[0]["text"]
    assert "displayed address" in answer
    assert "example.org" not in answer
    assert "No clear scam" not in answer


def test_whatsapp_link_only_and_multiple(service, wa):
    first = {**incoming("a"), "text": {"body": "https://bit.ly/abc"}}
    second = {
        **incoming("b"),
        "text": {"body": "https://www.paypal.com https://paypaI.com/?token=SECRET"},
    }
    assert webhook(wa, [first, second]).status_code == 200
    short, multiple = [entry["text"]["body"] for entry in service.sent]
    assert "Destination unknown" in short and "short link" in short
    assert "Link 2 — Likely scam" in multiple and "Link 1 — No obvious warning signs" in multiple
    assert "SECRET" not in multiple and "https://" not in multiple


def test_telegram_html_is_minimal_and_escaped():
    out = telegram.to_html("Likely scam  ·  Risk 82/100\n• a < b\n\nWhat to do: Don't pay.")
    assert "<b>Likely scam</b>" in out
    assert "<b>What to do:</b>" in out
    assert "a &lt; b" in out and "<b>•" not in out
    links = telegram.to_html("Link 2 — Likely scam\n• reason\nLink 1 — No obvious warning signs")
    assert "<b>Link 2 — Likely scam</b>" in links and "<b>Link 1" in links


def test_plain_link_is_not_a_guarantee(service):
    answer = asyncio.run(reply(service.client, "example.org"))
    assert "No obvious warning signs" in answer
    assert "can't confirm" in answer


# --- SMS (Twilio) adapter ---

SMS_URL = "https://example.test/webhooks/sms/twilio"


@pytest.fixture
def sms_client(service):
    with TestClient(sms.app) as client:
        sms.app.state.client = service.client
        yield client


def sms_post(client, body=KYC, sid="SM1", to="+15550001111", bad=False):
    params = {"Body": body, "From": "+919999999999", "To": to, "MessageSid": sid}
    sig = sms.twilio_signature("twilio-auth", SMS_URL, params)
    return client.post(
        "/webhooks/sms/twilio",
        data=params,
        headers={"X-Twilio-Signature": "bad" if bad else sig},
    )


def test_sms_verdict_and_signature(sms_client, service):
    res = sms_post(sms_client, bad=True)
    assert res.status_code == 403
    assert not service.scored
    res = sms_post(sms_client)
    assert res.status_code == 200
    assert "Likely scam" in res.text and "unofficial domain" in res.text
    assert "sbi-kyc.top" not in res.text
    assert service.scored == [KYC]


def test_sms_duplicate_and_wrong_number(sms_client, service):
    assert sms_post(sms_client).status_code == 200
    dup = sms_post(sms_client)
    assert dup.status_code == 200 and "Likely scam" not in dup.text
    assert service.scored == [KYC]
    other = sms_post(sms_client, sid="SM2", to="+19999999999")
    assert other.status_code == 200 and "Likely scam" not in other.text
    assert service.scored == [KYC]


def test_sms_help_and_link(sms_client, service):
    res = sms_post(sms_client, body="HELP", sid="SM3")
    assert "Forward a suspicious text" in res.text
    assert not service.scored
    res = sms_post(sms_client, body="https://bit.ly/abc", sid="SM4")
    assert "Destination unknown" in res.text


def test_sms_shorten_and_twiml_escape():
    long = "word " * 500
    out = sms.shorten(long.strip())
    assert len(out) <= sms.MAX_SMS_CHARS + 1
    assert sax_escape_ok(sms.twiml("<b>&</b>"))


def sax_escape_ok(x):
    return "&lt;b&gt;" in x and "&amp;" in x
