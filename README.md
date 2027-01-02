# Cipher

Cipher checks suspicious texts, emails and links. Forward a text or link to [@cipher_scam_bot on Telegram](https://t.me/cipher_scam_bot) for a verdict, the warning signs and a suggested next step. Leave out passwords, one-time codes and account details.

The web app checks email subjects and bodies for spam. In the **operations console**, teams can scan up to 500 SMS messages per CSV, review flagged messages and adjust sender and domain rules. Use a `message` column and an optional `sender_id` column.

Cipher inspects URLs without visiting sites or following redirects. A short link can hide its destination, and a clean-looking address can still lead to a scam.

## Run locally

Use Python 3.11, [uv](https://docs.astral.sh/uv/) and Node.js 22.12+.

Model files are excluded from Git. [Train the models](data/README.md) or restore trusted copies to `models/`. The API requires `lightgbm.joblib`, `fasttext.bin` and `meta_learner.joblib`. The email and URL classifiers use `email_model.joblib` and `url_model.joblib`.

```sh
# Terminal 1, from the repository root
uv sync --frozen
uv run uvicorn cipher.api:app --host 127.0.0.1 --port 8000
```

```sh
# Terminal 2, from the repository root
cd dashboard && npm ci && npm run dev
```

Once running, open `http://localhost:5173` (web app), `http://localhost:5173/#/console` (operations console), or `http://localhost:8000/docs` (API docs).

## Development

- Run `uv run pytest` for backend tests (Java 17 required for offline Spark feature-pipeline tests) and `cd dashboard && npm test && npm run lint && npm run build` for the frontend.
- See [configuration](.env.example) and [chat integrations](CHAT.md) for deployment settings.
- Review the [SMS benchmark](docs/sms-benchmark.md) and [email and URL evaluations](docs/email-url-evaluations.md). The SMS benchmark uses 90 curated examples alongside external UCI checks; the email and URL results use held-out splits.

[MIT license](LICENSE)
