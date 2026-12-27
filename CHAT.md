# Check a message in chat

Forward a text to the bot in a private conversation. Cipher replies to that message with a verdict, a risk score, up to three reasons and a next step. People who start in their phone's SMS app can use the app's Share action if it supports sharing text to the selected chat. Cipher has no access to the phone's inbox.

You can also send just a link. Cipher replies with an address verdict and advice. Messages with several links include individual results numbered by their position in the message. The reply shows up to five, prioritizing the riskiest. Telegram also checks whether a clickable address points to a different host.

Cipher inspects the address without opening the site or expanding redirects. A shortened link can return **Destination unknown**. **No obvious warning signs** means the address passed the available checks. A harmful page can still use an ordinary-looking address. See [link checks and the optional local phishing list](README.md#check-a-link).

## Start with Telegram

From the repository root, keep the existing scoring API running. If it is stopped, run the following in one terminal.

```bash
uv run uvicorn cipher.api:app --host 127.0.0.1 --port 8000
```

1. Open [BotFather](https://t.me/BotFather) in Telegram. Send `/newbot`, then choose a name and a unique username. Use a dedicated bot. See [Telegram's setup guide](https://core.telegram.org/bots/tutorial#obtain-your-bot-token).
2. In another terminal run `uv run python -m cipher.chat.telegram`. Paste the token at the hidden prompt. The worker prints your bot link after Telegram accepts the token.
3. Open that link and tap **Start**. Forward a test message such as “Hi Mum, this is my new number. Can you transfer money to my friend?” Expect a warning about the new number and payment request.
4. Use `/help` or `/privacy` in chat. Press Ctrl+C in the terminal to stop the worker.

The worker uses [long polling](https://core.telegram.org/bots/api#getupdates). Keep one worker running per bot with no other poller or registered webhook. No public server is needed. For unattended use, set `CIPHER_TELEGRAM_TOKEN` in the process environment or a private root `.env` file and run `uv run --env-file .env python -m cipher.chat.telegram`.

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

There is no SMS "account" to add like a Telegram bot — SMS forwarding goes to a real phone number. Cipher ships a Twilio inbound-SMS adapter: buy a number from [Twilio](https://www.twilio.com/docs/sms), point its messaging webhook at Cipher, and users forward a suspicious text to that number (long-press the message in their SMS app → Forward → enter Cipher's number). Cipher texts back the same verdict, reasons and next step, shortened to fit SMS segments. The forwarder's number is never treated as the original sender.

1. In a private root `.env` set `CIPHER_TWILIO_AUTH_TOKEN` (Twilio Auth Token from Console), `CIPHER_TWILIO_PHONE_NUMBER` (the number you bought, E.164), and `CIPHER_SMS_WEBHOOK_URL` (public HTTPS base URL that proxies to this service, no trailing path needed).
2. Keep the scoring API running and start the SMS webhook service:

    ```bash
    uv run --env-file .env uvicorn cipher.chat.sms:app --host 127.0.0.1 --port 8091 --no-access-log
    ```

3. Route only `/webhooks/sms/twilio` through a public HTTPS reverse proxy to port 8091. In Twilio Console, set the number's "A message comes in" webhook to `https://<your-host>/webhooks/sms/twilio` (HTTP POST). Requests are validated with Twilio's `X-Twilio-Signature`; unauthenticated requests get 403.
4. Forward a test text to the number and check the reply. Send `HELP` for usage.

Costs/limits: a Twilio number plus per-message fees (inbound + outbound reply segment). SMS availability/rules vary by country — in India, commercial SMS is regulated (DLT); a US/international Twilio number is the simplest way to receive forwards. Replies are truncated to 1,400 characters. `STOP`/`START` opt-outs are handled by Twilio itself.

## Show people where to forward

Set either or both of these **public identifiers** in `dashboard/.env.local` for Vite, or in the root `.env` for Docker Compose. Restart Vite or rebuild the dashboard. Only set them for accounts you control and have tested.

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
