# Email & URL Model Evaluations

Cipher trains two dedicated classifiers alongside its SMS engine—one for **email spam** (`POST /score/email`) and one for **phishing URLs** (`POST /score/url`). Both are evaluated strictly on a **stratified 80/20 held-out test split** (seed `42`, deduplicated prior to splitting).

## Headline Results (Held-Out 20% Splits)

| Model | Dataset | Test Cases | Accuracy | Macro F1 | Legit FP Rate | Positive Recall | Mean Latency |
|---|---|---:|---:|---:|---:|---:|---:|
| **Email** (`TF-IDF + LogReg`) | Apache SpamAssassin | 902 | **97.7%** | **0.9757** | 2.20% | 97.5% (`spam`) | 1.09 ms |
| **URL** (`LightGBM`, 30 features) | PhiUSIIL + Tranco top-60k | 44,229 | **98.6%** | **0.9854** | **0.36%** | **97.2%** (`scam`) | 0.75 ms |

---

## 1. Email Classifier (`POST /score/email`)

- **Model:** `TF-IDF` (1–2 word n-grams, 60k features) + Logistic Regression ([`src/cipher/email_model.py`](../src/cipher/email_model.py))
- **Corpus:** Apache SpamAssassin public corpus — **4,509** deduplicated emails (`3,607` train / `902` held-out test)
- **Mean CPU latency:** `1.09 ms` per email

### Per-Class Metrics (Held-Out Test Set)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `legit` | 98.3% | 97.8% | 0.9807 | 545 |
| `spam` | 96.7% | 97.5% | 0.9707 | 357 |

### Why a Dedicated Email Model Was Needed
When tested directly on 2,000 SpamAssassin emails (`results/external_benchmark.json`), the SMS hybrid engine achieved only **62.3% accuracy** with a **38.7% legit false-positive rate** (`6.87 ms` avg latency), because SMS-tuned urgency, link, and currency rules misfire on long-form emails. Training an email-specific classifier raised accuracy to **97.7%** and cut false positives from **38.7% down to 2.2%**.

---

## 2. URL Classifier (`POST /score/url`)

- **Model:** LightGBM on 30 lexical, host, and entropy URL-string features ([`src/cipher/url_model.py`](../src/cipher/url_model.py)) — inspects URLs purely offline without visiting pages or following redirects.
- **Corpus:** **221,143** deduplicated URLs (`176,914` train / `44,229` held-out test), combining:
  - **Phishing side:** PhiUSIIL Phishing URL Dataset (UCI 967)
  - **Legit side:** Tranco top-60k domains expanded with bare, `www.`, path, and query variants
- **Mean CPU latency:** `0.75 ms` per URL

### Per-Class Metrics (Held-Out Test Set)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `legit` | 97.7% | 99.6% | 0.9868 | 24,125 |
| `scam` | 99.6% | 97.2% | 0.9839 | 20,104 |

### Why Tranco Debiasing & an ML URL Model Were Needed
1. **Heuristics alone missed ordinary-looking phishing URLs:** On 2,000 PhiUSIIL URLs (`results/external_benchmark.json`), rule-based link heuristics alone achieved **95.5% precision** (`0.7%` legit FP) but only **14.8% scam recall**. Adding the LightGBM URL classifier lifted phishing recall to **97.2%** while keeping legit false positives at **0.36%**.
2. **Dataset shortcut fix:** PhiUSIIL's raw legitimate URLs are almost exclusively bare `www.` homepages with no paths or query strings, which caused an initial model trained solely on PhiUSIIL to flag normal URLs like `google.com/search?...` as phishing. Replacing the legit side with Tranco top-60k domains across bare, `www.`, path, and query variants removed that shortcut.

### Feature Set (30 URL-String Features)
- **Length & structure:** `url_length`, `host_length`, `path_length`, `query_length`, `subdomain_length`, `num_labels`, `num_subdomains`, `tld_length`, `path_depth`, `num_query_params`, `double_slash_path`, `ends_with_slash`
- **Protocol & host signals:** `has_https`, `has_ip_host`, `is_shortener`, `suspicious_tld`, `has_at_sign`, `has_port`, `punycode`, `has_redirect_param`
- **Character & entropy signals:** `digit_ratio`, `letter_ratio`, `hyphen_ratio`, `num_hyphens_host`, `num_digits_host`, `num_special_chars`, `special_char_ratio`, `suspicious_word_count`, `host_entropy`, `url_entropy`

---

## Reproduce & Raw Artifacts

```sh
uv run python scripts/train_email_url.py      # retrains models & writes results/trained_models_metrics.json
uv run python scripts/evaluate_external.py    # evaluates SMS/heuristic baselines on external corpora
```

Raw JSON files served by `GET /benchmark`:
- [`results/trained_models_metrics.json`](../results/trained_models_metrics.json)
- [`results/external_benchmark.json`](../results/external_benchmark.json)
