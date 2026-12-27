# 🛡️ Cipher: Real-Time SMS Scam, Smishing & Trust/Safety Platform

Cipher is an end-to-end SMS fraud and smishing defense platform built for telecoms, fintechs, CPaaS gateways, and Trust & Safety teams. It combines a sub-10ms stacked ML ensemble (**LightGBM + FastText + Logistic Regression Meta-Learner**) with a **deterministic Threat Intelligence & Adversarial De-obfuscation engine**, **TRAI DLT Sender ID spoofing detection**, **configurable Policy & Custom Rules**, **DPDP/GDPR/PCI-ready PII redaction**, **SQLite-backed audit & human-in-the-loop feedback**, and a **React + TypeScript Trust & Safety Operations Console**.

---

## 🤖 Telegram Bot

Set up Cipher on Telegram or WhatsApp to check forwarded texts in a private conversation. The reply explains the risk, lists the strongest warning signs and suggests a next step. Chat checks skip the console audit log.

### Quick Start — Telegram

1. From the repository root, keep the existing scoring API running. If it is stopped, run:

   ```bash
   uv run uvicorn cipher.api:app --host 127.0.0.1 --port 8000
   ```

2. Open [BotFather](https://t.me/BotFather) in Telegram. Send `/newbot`, then choose a name and a unique username. Use a dedicated bot. See [Telegram's setup guide](https://core.telegram.org/bots/tutorial#obtain-your-bot-token).

3. In another terminal run `uv run --env-file .env python -m cipher.chat.telegram`. Paste the token at the hidden prompt. The worker prints your bot link after Telegram accepts the token.

4. Open that link and tap **Start**. Forward a test message such as `"Hi Mum, this is my new number. Can you transfer money to my friend?"` Expect a warning about the new number and payment request.

5. Use `/help` or `/privacy` in chat. Press Ctrl+C in the terminal to stop the worker.

The worker uses long polling. Keep one worker running per bot with no other poller or registered webhook. No public server is needed. For unattended use, set `CIPHER_TELEGRAM_TOKEN` in the process environment or a private root `.env` file and run `uv run --env-file .env python -m cipher.chat.telegram`.

### What the bot checks

- **Wording**: changed-number+payment, credential harvest, UPI PIN collection, spoofed sender, brand sender mismatch, blocklisted sender, authority extortion, job/task scam, lottery prize, delivery smishing, KYC account phishing, urgency pressure, adversarial obfuscation, promotional marketing.
- **Links**: local analysis only — never opens the site or expands redirects. Detects lookalike domains, disguised destinations, suspicious redirects, risky downloads and known phishing URLs from an optional local blocklist. Checks whether a clickable address points to a different host. Shows up to 5 results, prioritizing the riskiest.
- **Verdict**: `Likely scam` / `Likely legit` / `Suspicious — verify first` / `No clear scam detected`, with risk score 0–100 and up to 3 reason bullets + "What to do:" advice.

### WhatsApp (requires Meta Business Platform)

See [CHAT.md](/home/arnav_kulkarni/Desktop/cipher/cipher/CHAT.md) for the full setup flow: Cloud API number, webhook registration, verify token, and forward a test text from a permitted phone to the business number.

---

## 🔗 Check a Link

Select **Check a link** on the home page, send a URL in chat, or use the API directly.

Cipher inspects the address locally using rules, domain policies and an optional phishing list. It checks for lookalike names, disguised destinations, embedded redirect targets and other warning signs. It never requests the submitted page or expands short links. `UNKNOWN` means the destination is unclear. `SUSPICIOUS` means there are warning signs worth checking. `NO_OBVIOUS_RISK` cannot guarantee a safe page.

For a local list of known phishing pages, set `CIPHER_PHISHING_URLS` in the API environment to the path of a UTF-8 file with one URL per line. Blank lines and lines starting with `#` are ignored. Entries match the normalized host, non-default port, path and query. The scheme and fragment are ignored. Restart the API after updates. No live reputation feed is enabled by default.

### API

```bash
curl -sS http://127.0.0.1:8000/score/link \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://paypal.com.billing.example/signin"}'
```

This example returns `LIKELY_SCAM` because the address puts a familiar brand under an unrelated domain. The response includes the host, verdict, signal IDs and reasons. Send one HTTP(S) address or bare domain, up to 2,000 characters. Supply the `X-API-Key` header if configured. This endpoint skips the audit log. For a full message, use `POST /score` and read `url_analysis.links` in message order.

### New: Email & URL Scoring API

| Endpoint | Input | Output |
|---|---|---|
| `POST /score/email` | `{"subject": "...", "text": "..."}` | `prediction`, `spam_probability`, `latency_ms` |
| `POST /score/url` | `{"url": "https://…"}` | `heuristic_verdict`, `model_phishing_probability`, `model_verdict`, `latency_ms`, `reasons` |

- **Email model**: TF-IDF (1–2 gram, 60k features) + Logistic Regression, trained on the Apache SpamAssassin public corpus and measured on held-out mail it never saw during training (97.7% accuracy, 97.6% macro F1, 2.2% legit false-positive rate).
- **URL model**: LightGBM on 29 URL-string features (length, subdomains, TLD, IP host, entropy, suspicious words, path depth, redirect params, etc.), trained on PhiUSIIL phishing URLs + Tranco top‑60k legit domains with generic-path debiasing (98.6% accuracy, 98.5% macro F1, 97.2% scam recall, 0.36% legit false-positive rate, 0.75 ms avg latency).

---

## 🏗️ Architecture Overview

```
[Raw SMS + Optional Sender ID (e.g. VK-HDFCBK, AD-HDFC0K, +91...)]
                                │
        ┌───────────────────────┴───────────────────────┐
        ▼                                               ▼
[Adversarial Normalizer & Threat Intel]        [Stacked ML Ensemble]
 • Zero-width / Homoglyph / Leetspeak / Spaced   • LightGBM (9 features)
 • URL / High-abuse TLD / Brand Impersonation    • FastText (subword/bigrams)
 • DLT Header Verification & Spoof Detection    • Meta-Learner (calibrated)
 • Protective Bank OTP & Debit-Alert Guard
         └───────────────────────┬───────────────────────┘
                                 ▼
        [Hybrid Fusion + Configurable Policy & Custom Rules]
         Verdict: ALLOW | FLAG_REVIEW | BLOCK  + Risk Score (0-100)
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
[PII Redaction]       [SQLite WAL Store]      [FastAPI Enterprise API]
 <OTP> <PHONE>         Audit Logs, Triage      /score, /score/batch, /score/csv
 <ACCOUNT> <PAN>       Queue, Feedback &       /policy, /rules, /audit, /feedback
 <AADHAAR> <UPI_ID>    JSONL Export            /ops/summary, /benchmark, /metrics
 <EMAIL> <TEXT>                              │
                                  ▼
                               [React + TS Trust & Safety Console]
                                Live Inspector • Batch Scanner • Triage
                                Policy & Rules • Email & URL Checker
                                Adversarial Benchmark
```

---

## 📊 Performance Benchmarks

### 1. Curated 90-Case Real-World Threat & Adversarial Benchmark

Evaluated on [`data/benchmark/real_world_benchmark.json`](data/benchmark/real_world_benchmark.json) (90 messages across 9 subcategories: legit bank OTPs, transactional alerts, personal ham, promotional spam, KYC phishing, UPI payment fraud, delivery/customs smishing, job/impersonation scams, and leetspeak/homoglyph/spoofed-sender evasions):

| Metric | Raw ML Ensemble | Cipher Hybrid Engine |
|---|---:|---:|
| **Macro F1** | 0.3777 | **0.9323** |
| **Overall Accuracy** | 37.78% | **95.56%** |
| **Legit Bank OTP False-Positive Rate** | 70.0% (7/10) | **0.0% (0/10)** |
| **Modern Scam Recall (50 cases)** | 12.0% (6/50) | **98.0% (49/50)** |
| **Adversarial Evasion Recall (10 cases)** | 10.0% (1/10) | **100.0% (10/10)** |
| **Mean Latency (CPU)** | 0.44 ms | **1.13 ms** (p95 1.51 ms, p99 1.85 ms) |

These are regression results from a small curated SMS set used during development. They do not measure standalone URL detection or performance on new chat messages.

### 2. External Datasets (Cipher Was Not Trained On)

| Dataset | Cases | Mode | Hybrid Accuracy | Legit FP Rate | Scam/Spam Recall |
|---|---:|---:|---:|---:|---:|
| UCI SMS Spam Collection | 1,642 | message | 95.1% | 0.3% | — |
| SpamAssassin email corpus | 2,000 | message | 62.3% | 38.7% | — |
| PhiUSIIL phishing URLs (UCI 967) | 2,000 | link_only | 57.4% | 0.7% | 14.8% scam recall |

Trained models (held-out 20% only, not used during training):

| Model | Accuracy | Macro F1 | Legit FP | Positive Recall | Avg Latency | Source |
|---|---:|---:|---:|---:|---:|---|
| Email (SpamAssassin) | 97.7% | 97.6% | 2.2% | — | — | Apachen SpamAssassin public corpus |
| URL (PhiUSIIL + Tranco) | 98.6% | 98.5% | 0.36% | 97.2% scam recall | 0.75 ms | PhiUSIIL + Tranco top-60k legit domains |

---

### 3. Original Real-Only Holdout Test Set (1,179 messages)

| Model | Architecture / Inputs | Macro F1 | Legit F1 | Spam F1 | Scam F1 |
|---|---|---|---|---|---|
| **Baseline** | Logistic Regression on 9 engineered features | 0.6625 | 0.9312 | 0.5563 | 0.5000 |
| **LightGBM** | Multiclass GBDT on 9 engineered features | 0.6697 | 0.9341 | 0.5750 | 0.5000 |
| **FastText** | Subword N-gram embeddings on cleaned text | 0.9109 | 0.9880 | 0.9447 | 0.8000 |
| **Stacked Ensemble** | Balanced Logistic Regression on Base Probs + Scaled Signals | **0.9131** | **0.9890** | **0.9502** | **0.8000** |

---

## ✨ Key Production Capabilities

- **Zero-False-Positive OTP Protection**: Negation-aware OTP detection (`"Do not share OTP"` no longer triggers credential-theft false positives) paired with verified TRAI DLT header checks keeps legitimate bank OTPs flowing (`ALLOW`).
- **Adversarial Evasion Defense**: Sub-millisecond de-obfuscation strips zero-width characters, folds Cyrillic/Greek/fullwidth homoglyphs, decodes leetspeak (`URG3NT`, `bl0cked`, `V3rify`), and collapses spaced tokens (`H D F C`, `O T P`).
- **Local URL & Brand Impersonation Intelligence**: Zero-network detection of shortened URLs, high-abuse TLDs (`.top`, `.xyz`, `.cc`, etc.), IP literals, punycode, off-platform lures (`wa.me`, `t.me`), and lookalike brand domains (`sbi-kyc-update.top`, `indiapost-track.cc`).
- **DLT Sender ID Verification & Spoof Detection**: Parses Indian TRAI DLT headers (`XX-YYYYYY`, optional `-S/-T/-P/-G` suffixes), detects 1-edit/confusable lookalike headers (`AD-HDFC0K` vs `HDFCBK`), and flags personal numeric senders impersonating banks or government agencies.
- **Compliance-Ready PII Redaction**: Masks `<OTP>`, `<PAN>`, `<AADHAAR>`, `<CARD>`, `<ACCOUNT>`, `<PHONE>`, `<UPI_ID>`, and `<EMAIL>` in ~0.07 ms before persisting audit logs or feedback.
- **Live Policy, Allowlists/Blocklists & Custom Rules**: Hot-reloadable thresholds (`scam_block_threshold`, `scam_review_threshold`, `spam_block_threshold`), DLT sender/domain allowlists & blocklists, and custom `keyword` / `regex` / `domain` / `sender` rules persisted in SQLite.
- **Human-in-the-Loop Triage & Retraining Export**: Flagged messages flow into `/review-queue`; analyst confirmations (`POST /feedback`) track live FP/FN rates and export clean PII-redacted JSONL (`GET /feedback/export`).
- **Production Operations**: Vectorized batch & CSV scoring (500 messages in <1s), Prometheus `/metrics`, optional API key auth (`CIPHER_API_KEY`), and per-IP sliding-window rate limiting (`CIPHER_RATE_LIMIT_RPM`).
- **Email & URL Scoring**: Separate models for email text and URL strings, never open pages or expand short links. See `/score/email` and `/score/url` API docs.

---

## 🚀 Quickstart & Setup

### Prerequisites

- Python 3.11
- OpenJDK 17 (for offline PySpark feature pipeline)
- [`uv`](https://github.com/astral-sh/uv) & Node.js 20+ (for React dashboard)

### 1. Install Dependencies

```bash
uv sync
cd dashboard && npm install
```

### 2. Run Tests & Real-World Benchmark

```bash
# Backend unit, engine, storage, policy, and API tests
uv run python -m pytest

# Run 90-case real-world & adversarial threat benchmark
uv run python scripts/evaluate_benchmark.py

# Frontend tests, lint, and production build
cd dashboard && npm test -- --run && npm run lint && npm run build
```

### 3. Start Services

```bash
# FastAPI Scoring & Operations API
uv run uvicorn cipher.api:app --host 0.0.0.0 --port 8000
# Interactive OpenAPI Docs: http://localhost:8000/docs
# Health Checks: GET /health, GET /health/details
# Scoring: POST /score, POST /score/batch, POST /score/csv
# Operations & Governance: GET/PUT /policy, GET/POST/PATCH/DELETE /rules, GET /audit, GET /review-queue, POST/GET /feedback, GET /feedback/export, GET /ops/summary, GET /benchmark, GET /metrics

# React + TypeScript Trust & Safety Operations Console
cd dashboard
npm run dev
# Open http://localhost:5173/ to explore
```

---

## 📁 Project Structure (top-level)

```
cipher/
├── .env.example          # Optional secrets (never commit)
├ .gitignore              # Ignores .env, data/raw/, models/bin, node_modules, etc.
├── CHAT.md               # Telegram/WhatsApp setup, SMS forwarding, email/URL API docs
├── README.md             # You are here
├── pyproject.toml
├── uv.lock
├── requirements.txt      # Auto-generated by `uv export`
├── Dockerfile
├── docker-compose.yml
├── models/               # Trained model bundles (.joblib)
├── data/
│   ├── benchmark/        # 90-case real-world benchmark
│   ├── external/         # External datasets (SMS, SpamAssassin, PhiUSIIL, Tranco)
│   └── processed/        # Feature artifacts
├── scripts/              # Evaluation & training scripts
├── src/                  # Source code
├── tests/                # 282+ unit / integration tests
├── dashboard/            # React + TypeScript console + landing page
├── results/              # benchmark + trained_models metrics JSON
└── summary.md
```

---

## 🐳 Docker Deployment

```bash
docker compose up --build
```

- **Spark Job**: `scamshield-spark-job` (offline batch feature pipeline)
- **FastAPI API**: `http://localhost:8000`
- **React landing page**: `http://localhost:5173/`
- **React Operations Console**: `http://localhost:5173/#/console`

See [`*.env.example`](.env.example) for optional security and storage settings (`CIPHER_API_KEY`, `CIPHER_RATE_LIMIT_RPM`, `CIPHER_DB_PATH`, `CORS_ALLOWED_ORIGIN`) and [`VERIFICATION.md`](VERIFICATION.md) for smoke-test checks.

---
*Copyright © 2026 Cipher contributors. MIT License.*