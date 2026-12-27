"""Telegram private chat bot. Run one long-polling worker per dedicated bot."""

import asyncio
import html
import logging
import os
import re
import sys
from getpass import getpass

import httpx

from cipher.links import parse_address

from .delivery import Receipts, RetryDelivery, required
from .replies import reply

logger = logging.getLogger(__name__)


def to_html(text: str) -> str:
    """Bold only the verdict, link headings and action label; keep the rest plain.

    Replies never contain raw URLs or user HTML, but escape anyway so any
    stray ``<``/``&`` in template text can't break Telegram's HTML parser.
    """
    out = html.escape(text, quote=False)
    out = re.sub(r"(^|\n)([^\n·]+?)(  ·  Risk )", r"\1<b>\2</b>\3", out, count=1)
    out = re.sub(r"(^|\n)(Link(?: \d+)? — [^\n]+)", r"\1<b>\2</b>", out)
    out = re.sub(r"(^|\n)(What to do:)", r"\1<b>\2</b>", out)
    out = re.sub(r"(^|\n)(Caption only\.)", r"\1<b>\2</b>", out)
    out = re.sub(r"(^|\n)(Suspicious link —[^\n]+)", r"\1<b>\2</b>", out)
    return out


def with_hidden_links(text: str, entities: list[dict]) -> tuple[str, bool]:
    """Telegram entity ranges count UTF-16 units, including surrogate pairs."""
    targets = []
    mismatch = False
    encoded = text.encode("utf-16-le")
    for entity in entities:
        if entity.get("type") != "text_link" or not entity.get("url"):
            continue
        target = entity["url"]
        targets.append(target)
        start = 2 * entity.get("offset", 0)
        end = start + 2 * entity.get("length", 0)
        label = encoded[start:end].decode("utf-16-le", errors="replace").strip()
        shown, actual = parse_address(label), parse_address(target)
        if shown and (not actual or shown.host.removeprefix("www.") != actual.host.removeprefix("www.")):
            mismatch = True
    return "\n".join([text, *targets]), mismatch


async def handle(client: httpx.AsyncClient, receipts: Receipts, token: str, update: dict) -> None:
    message = update.get("message") or {}
    chat = message.get("chat", {})
    if chat.get("type") != "private" or message.get("from", {}).get("is_bot"):
        return
    if not message.get("message_id") or not chat.get("id"):
        return
    with receipts.claim(f"telegram:{token.split(':')[0]}:{update['update_id']}") as fresh:
        if not fresh:
            return
        caption = not message.get("text")
        text = message.get("caption" if caption else "text") or ""
        entities = message.get("caption_entities" if caption else "entities", [])
        text, mismatch = with_hidden_links(text, entities)
        answer = await reply(client, text, caption=caption, mismatch=mismatch)
        response = await client.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={
                "chat_id": chat["id"],
                "text": to_html(answer),
                "parse_mode": "HTML",
                "reply_parameters": {"message_id": message["message_id"]},
                "link_preview_options": {"is_disabled": True},
            },
        )
        if response.status_code in (400, 403):
            # Deleted message / blocked bot. Don't stall every other user's updates.
            logger.warning("Telegram rejected a reply (HTTP %d)", response.status_code)
            return
        if not response.is_success or not response.json().get("ok"):
            raise RetryDelivery


async def run() -> None:
    # Telegram puts credentials in the URL, including in HTTPX request logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    if not os.getenv("CIPHER_TELEGRAM_TOKEN") and sys.stdin.isatty():
        token = getpass("Dedicated BotFather token (hidden, not saved): ").strip()
    else:
        token = required("CIPHER_TELEGRAM_TOKEN")
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        raise SystemExit("Invalid Telegram token format")
    receipts = Receipts()
    offset = 0
    connected = False
    delay = 1
    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        while True:
            try:
                if not connected:
                    me = await client.post(f"https://api.telegram.org/bot{token}/getMe")
                    if me.status_code in (401, 404):
                        raise SystemExit("Telegram rejected the bot token.")
                    if not me.is_success or not me.json().get("ok"):
                        raise RetryDelivery
                    print(
                        f"Open https://t.me/{me.json()['result']['username']} and tap Start.", flush=True
                    )
                    connected = True
                res = await client.post(
                    f"https://api.telegram.org/bot{token}/getUpdates",
                    json={"timeout": 25, "offset": offset, "allowed_updates": ["message"]},
                    timeout=35,
                )
                if res.status_code in (401, 404, 409):
                    raise SystemExit("Check the bot token, active webhook and other polling workers.")
                if not res.is_success or not res.json().get("ok"):
                    raise RetryDelivery
                for update in res.json()["result"]:
                    await handle(client, receipts, token, update)
                    # Confirm only after a successful reply or intentionally ignored update.
                    offset = update["update_id"] + 1
                delay = 1
            except (httpx.HTTPError, RetryDelivery, ValueError):
                logger.warning("Telegram unavailable. Retrying in %d seconds.", delay)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60)


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
