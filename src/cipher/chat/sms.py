"""SMS forwarding adapter (Twilio inbound webhook).

Users forward a suspicious text to Cipher's SMS number (long-press the
message in their SMS app -> Forward -> enter Cipher's number). This
webhook scores it and texts back a verdict with reasons. It never treats
the forwarder's number as the original sender, and never opens links.

Run separately from the scoring API, behind public HTTPS only on this
route:

    uv run --env-file .env uvicorn cipher.chat.sms:app \
        --host 127.0.0.1 --port 8091 --no-access-log
"""

import base64
import hashlib
import hmac
import logging
import re
import xml.sax.saxutils as sax
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse

from .delivery import Receipts, required
from .replies import UNAVAILABLE, reply

logger = logging.getLogger(__name__)

# Twilio bills per segment (~160 chars GSM-7); keep replies bounded.
MAX_SMS_CHARS = 1400

SMS_HELP = (
    "Forward a suspicious text here and I'll reply whether it looks like a scam, "
    "why, and what to do. I don't open links. Don't forward live codes or passwords."
)


def twilio_signature(auth_token: str, url: str, params: dict[str, str]) -> str:
    """Twilio request validation: HMAC-SHA1 over URL + sorted key/value pairs."""
    payload = url + "".join(key + params[key] for key in sorted(params))
    digest = hmac.new(auth_token.encode(), payload.encode(), hashlib.sha1).digest()
    return base64.b64encode(digest).decode()


def valid_signature(auth_token: str, url: str, params: dict[str, str], signature: str) -> bool:
    return hmac.compare_digest(twilio_signature(auth_token, url, params), signature or "")


def twiml(message: str) -> str:
    return f'<?xml version="1.0" encoding="UTF-8"?><Response><Message>{sax.escape(message)}</Message></Response>'


def shorten(text: str, limit: int = MAX_SMS_CHARS) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip()
    return cut + "…"


@asynccontextmanager
async def lifespan(app: FastAPI):
    state = app.state
    state.auth_token = required("CIPHER_TWILIO_AUTH_TOKEN")
    # Public HTTPS URL Twilio POSTs to; required for signature validation.
    state.webhook_url = required("CIPHER_SMS_WEBHOOK_URL").rstrip("/")
    if not state.webhook_url.startswith("https://"):
        raise RuntimeError("CIPHER_SMS_WEBHOOK_URL must be a public https:// URL")
    number = required("CIPHER_TWILIO_PHONE_NUMBER")
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", number):
        raise RuntimeError("CIPHER_TWILIO_PHONE_NUMBER must be E.164, e.g. +15551234567")
    state.phone_number = number
    state.receipts = Receipts()
    async with httpx.AsyncClient(timeout=6, trust_env=False) as client:
        state.client = client
        yield


app = FastAPI(lifespan=lifespan, openapi_url=None)


@app.get("/healthz")
async def healthz():
    return {"ok": True, "channel": "sms"}


@app.post("/webhooks/sms/twilio")
async def receive(request: Request):
    state = request.app.state
    form = await request.form()
    params = {str(k): str(v) for k, v in form.items()}
    url = state.webhook_url
    if not url.endswith("/webhooks/sms/twilio"):
        url = url + "/webhooks/sms/twilio"
    if not valid_signature(
        state.auth_token, url, params, request.headers.get("x-twilio-signature", "")
    ):
        raise HTTPException(403)

    sid = params.get("MessageSid", "")
    body = params.get("Body", "").strip()
    if params.get("To") and params["To"] != state.phone_number:
        return PlainTextResponse(twiml(""), media_type="application/xml")

    if body.casefold() in {"help", "start", "hi", "hello"}:
        text = SMS_HELP
    elif not sid:
        # No delivery ID to dedupe on; answer directly.
        text = await reply(state.client, body)
    else:
        try:
            with state.receipts.claim(f"sms:{state.phone_number}:{sid}") as fresh:
                if not fresh:
                    # Twilio retry of an already-answered message.
                    return PlainTextResponse(twiml(""), media_type="application/xml")
                text = await reply(state.client, body)
        except Exception:
            logger.warning("SMS scoring failed; replying UNAVAILABLE", exc_info=True)
            text = UNAVAILABLE
    return PlainTextResponse(twiml(shorten(text)), media_type="application/xml")
