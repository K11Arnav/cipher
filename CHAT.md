# Chat integrations

All three adapters use the [local scoring API](README.md#run-locally). They accept forwarded text and links and reply with warning signs and advice. Replies prioritize the five riskiest links and keep their original numbering. Telegram also compares clickable addresses with their hidden destinations.

To flag known phishing pages, set `CIPHER_PHISHING_URLS` in the API environment to a local UTF-8 file with one URL per line. Blank lines and lines starting with `#` are ignored. Restart the API to reload the list.

## Telegram

Run `uv run python -m cipher.chat.telegram` and enter the token at the hidden prompt, or run `uv run --env-file .env python -m cipher.chat.telegram` with `CIPHER_TELEGRAM_TOKEN` configured. Use one polling worker per bot and disable any webhook for that bot. No public endpoint is required.

## Connect WhatsApp

Use a [WhatsApp Business Platform](https://developers.facebook.com/documentation/business-messaging/whatsapp/overview/) Cloud API number. Start with Meta's test number and a permitted test recipient. This adapter does not log in to a personal WhatsApp account.

1. In a private root `.env` file set these values from your Meta app. Keep secrets outside source control and out of the dashboard.

   | Variable | Value |
   | --- | --- |
   | `CIPHER_WHATSAPP_PHONE_ID` | The numeric business phone number ID from API Setup |
   | `CIPHER_WHATSAPP_GRAPH_VERSION` | The Graph API version in your app's API example, including the leading `v` |
   | `CIPHER_WHATSAPP_ACCESS_TOKEN` | A token allowed to send messages from the number |
   | `CIPHER_WHATSAPP_APP_SECRET` | The Meta app secret used to verify event signatures |
   | `CIPHER_WHATSAPP_VERIFY_TOKEN` | A separate random value you create for callback verification |

2. Keep the scoring API running and start the separate webhook service.

   ```bash
   uv run --env-file .env uvicorn cipher.chat.whatsapp:app --host 127.0.0.1 --port 8090 --no-access-log
   ```

3. Route only `/webhooks/whatsapp` through a public HTTPS reverse proxy to port 8090. Keep port 8000 and the operations console private. Omit query strings and request bodies from proxy logs. The verification request includes your verify token.
4. In [Meta's webhook configuration](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/overview/) set the HTTPS callback URL ending in `/webhooks/whatsapp` and the same verify token. Subscribe to `messages` for your WhatsApp Business Account. Forward a test text from the permitted phone to the business number and check the reply.

The callback verifies the subscription challenge and each signed request. It skips status updates and messages for other phone IDs. Failed reply requests return HTTP 503 so delivery can be retried. Monitor provider delivery statuses in Meta. Acceptance by the [Messages API](https://developers.facebook.com/documentation/business-messaging/whatsapp/reference/whatsapp-business-phone-number/message-api) does not guarantee delivery to the phone.

## Forward by SMS

Forward messages to a Twilio phone number that supports inbound and outbound SMS. Cipher replies to the forwarding number and leaves the original sender unknown. Number and messaging fees may apply.

1. In a private root `.env` set `CIPHER_TWILIO_AUTH_TOKEN` (Twilio Auth Token from Console), `CIPHER_TWILIO_PHONE_NUMBER` (the number you bought, E.164), and `CIPHER_SMS_WEBHOOK_URL` (public HTTPS base URL that proxies to this service, no trailing path needed).
2. Keep the scoring API running and start the SMS webhook service.

    ```bash
    uv run --env-file .env uvicorn cipher.chat.sms:app --host 127.0.0.1 --port 8091 --no-access-log
    ```

3. Route only `/webhooks/sms/twilio` through a public HTTPS reverse proxy to port 8091. In Twilio Console, set the number's "A message comes in" webhook to `https://<your-host>/webhooks/sms/twilio` (HTTP POST). Requests are validated with Twilio's `X-Twilio-Signature`; unauthenticated requests get 403.
4. Forward a test text to the number and check the reply. Send `HELP` for usage.

## Show people where to forward

Set public identifiers in `dashboard/.env.local` for Vite. Docker Compose also accepts the Telegram and WhatsApp identifiers in the root `.env`. Restart Vite or rebuild the dashboard. Only set them for accounts you control and have tested.

- `VITE_CIPHER_TELEGRAM_BOT` is the bot username.
- `VITE_CIPHER_WHATSAPP_NUMBER` is the public phone number in international digits, including country code.
- `VITE_CIPHER_SMS_NUMBER` is Cipher's SMS forwarding number in E.164 (`+...`). Shown as "SMS +…" text, since a forward needs manual entry in the SMS app.

The landing page hides missing destinations. Links open the chat without putting message text into a URL. Never put provider credentials in a `VITE_` variable.

## Limits and data handling

- The adapters call `POST /score` at `CIPHER_CHAT_API_URL` (default `http://127.0.0.1:8000`) with `record_audit: false`. If the API requires a key, set the same `CIPHER_API_KEY` in the adapter environment. Use a trusted private connection to the scorer.
- The chat provider and Cipher receive the message. Do not forward active codes, passwords or sensitive account information. The adapters never supply the forwarder's chat identity as the sender ID. A sender label in the text is a clue, not proof of identity.
- Replies use predefined explanations keyed to Cipher's risk signals. The score is a risk indicator, not a probability or guarantee. The models were developed for SMS. The curated SMS benchmark does not measure chat performance.
- Text and captions up to 2,000 characters are supported. Telegram link targets count toward that limit. Attachments, screenshots and audio are never downloaded or scanned. An unavailable scorer returns a message asking the user to retry.
- The adapters store a hash of each delivery ID, processing status and expiration time in `CIPHER_CHAT_RECEIPTS` (default `data/chat-receipts.db`). Completed entries expire after eight days and are removed on the next delivery. Keep this SQLite file on persistent local storage. A crash after sending but before recording success can still produce a duplicate reply.
- Run `uv run pytest -q tests/test_chat.py` to test with real models and simulated provider requests. This requires no provider credentials.
