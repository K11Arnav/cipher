"""Isolated HTTPS callback for the WhatsApp Business Platform."""

import hmac
import json
import logging
import re
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse

from .delivery import Receipts, RetryDelivery, required
from .replies import reply

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    state = app.state
    state.secret = required("CIPHER_WHATSAPP_APP_SECRET").encode()
    state.verify = required("CIPHER_WHATSAPP_VERIFY_TOKEN").encode()
    state.token = required("CIPHER_WHATSAPP_ACCESS_TOKEN")
    state.phone_id = required("CIPHER_WHATSAPP_PHONE_ID")
    version = required("CIPHER_WHATSAPP_GRAPH_VERSION")
    if not re.fullmatch(r"[0-9]+", state.phone_id) or not re.fullmatch(r"v[0-9]+\.[0-9]+", version):
        raise RuntimeError("Check the WhatsApp phone number ID and Graph API version")
    state.endpoint = f"https://graph.facebook.com/{version}/{state.phone_id}/messages"
    state.receipts = Receipts()
    async with httpx.AsyncClient(timeout=6, trust_env=False) as client:
        state.client = client
        yield


app = FastAPI(lifespan=lifespan, openapi_url=None)


@app.get("/webhooks/whatsapp")
async def verify(request: Request):
    query = request.query_params
    token = query.get("hub.verify_token", "").encode()
    if query.get("hub.mode") != "subscribe" or not hmac.compare_digest(token, request.app.state.verify):
        raise HTTPException(403)
    if not query.get("hub.challenge"):
        raise HTTPException(400)
    return PlainTextResponse(query["hub.challenge"])


def inbound(payload: dict, phone_id: str):
    if payload.get("object") != "whatsapp_business_account":
        return
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            if (
                change.get("field") != "messages"
                or value.get("metadata", {}).get("phone_number_id") != phone_id
            ):
                continue
            for message in value.get("messages", []):
                if message.get("type") in {"system", "reaction"} or message.get("group_id"):
                    continue
                if message.get("id") and (message.get("from") or message.get("from_user_id")):
                    yield message


async def deliver(state, message: dict):
    kind = message.get("type")
    text = ""
    if kind == "text":
        text = message.get("text", {}).get("body", "")
    elif kind in {"image", "video", "document"}:
        text = message.get(kind, {}).get("caption", "")
    answer = await reply(state.client, text, caption=kind != "text")
    recipient = (
        {"to": message["from"]} if message.get("from") else {"recipient": message["from_user_id"]}
    )
    res = await state.client.post(
        state.endpoint,
        headers={"Authorization": f"Bearer {state.token}"},
        json={
            "messaging_product": "whatsapp",
            **recipient,
            "context": {"message_id": message["id"]},
            "type": "text",
            "text": {"preview_url": False, "body": answer},
        },
    )
    if not res.is_success or not res.json().get("messages"):
        logger.warning("WhatsApp rejected a reply (HTTP %d)", res.status_code)
        raise RetryDelivery


@app.post("/webhooks/whatsapp")
async def receive(request: Request):
    state = request.app.state
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 2_000_000:
            raise HTTPException(413)
        body.extend(chunk)
    expected = "sha256=" + hmac.digest(state.secret, body, "sha256").hex()
    if not hmac.compare_digest(
        expected.encode(), request.headers.get("x-hub-signature-256", "").encode()
    ):
        raise HTTPException(403)
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(400) from None
    if not isinstance(payload, dict):
        raise HTTPException(400)

    retry = False
    for message in inbound(payload, state.phone_id):
        try:
            with state.receipts.claim(f"whatsapp:{state.phone_id}:{message['id']}") as fresh:
                if fresh:
                    await deliver(state, message)
        except (httpx.HTTPError, RetryDelivery, ValueError):
            # Finish other messages in this batch. Retries skip completed replies.
            retry = True
    if retry:
        raise HTTPException(503)
    return {"ok": True}
