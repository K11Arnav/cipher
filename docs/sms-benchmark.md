# SMS Benchmark

Evaluations for Cipher's SMS detection pipeline across three slices:

1. **Curated 90-case threat & adversarial benchmark** — modern Indian/global smishing, bank OTPs, promotional spam, and obfuscated/spoofed attacks.
2. **External UCI SMS Spam Collection** — 1,642 messages (`legit` vs `spam`) checking false positives on unseen SMS traffic.
3. **Real-only holdout split** — 1,179 non-synthetic rows from the original training pipeline.

---

## 1. Curated 90-Case Real-World & Adversarial Benchmark

Compares the **Raw ML Ensemble** (LightGBM + FastText + Logistic Regression meta-learner alone) against the **Cipher Hybrid Engine** (ML ensemble fused with adversarial de-obfuscation, URL/brand impersonation checks, TRAI DLT header verification, and protective OTP guard).

| Metric | Raw ML Ensemble | Cipher Hybrid Engine |
|---|---:|---:|
| **Macro F1** | 0.3777 | **0.9323** |
| **Overall Accuracy** | 37.8% | **95.6%** |
| **Legit Bank OTP False-Positive Rate** | 70.0% (7/10) | **0.0% (0/10)** |
| **Legit Transactional Alert FP Rate** | 50.0% (5/10) | **30.0% (3/10)** |
| **Modern Scam Recall** (50 cases) | 12.0% (6/50) | **98.0% (49/50)** |
| **Adversarial Evasion Recall** (10 cases) | 10.0% (1/10) | **100.0% (10/10)** |
| **Mean / p95 / p99 CPU Latency** | 0.44 / 0.50 / 0.83 ms | **1.13 / 1.51 / 1.85 ms** |

**Hybrid verdict distribution (90 cases):** `27 ALLOW` · `4 FLAG_REVIEW` · `59 BLOCK`

### Per-Class Performance (Hybrid Engine)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `legit` | 100.0% | 90.0% | 0.9474 | 30 |
| `spam` | 76.9% | 100.0% | 0.8696 | 10 |
| `scam` | 98.0% | 98.0% | 0.9800 | 50 |

### Breakdown by Subcategory (10 Cases Each)

| Subcategory | Expected | Raw ML Accuracy | Cipher Hybrid Accuracy |
|---|---|---:|---:|
| `legit_bank_otp` | `legit` | 30.0% | **100.0%** |
| `legit_transactional_alert` | `legit` | 50.0% | **70.0%** |
| `legit_personal` | `legit` | 100.0% | **100.0%** |
| `promotional_spam` | `spam` | 100.0% | **100.0%** |
| `kyc_banking_phishing` | `scam` | 30.0% | **100.0%** |
| `upi_payment_fraud` | `scam` | 20.0% | **90.0%** |
| `delivery_customs_smishing` | `scam` | 0.0% | **100.0%** |
| `job_task_and_impersonation_scam` | `scam` | 0.0% | **100.0%** |
| `adversarial_evasion_scam` | `scam` | 10.0% | **100.0%** |

> **Caveat:** These 90 cases are hand-authored stress tests covering modern attack vectors (`.top`/`.xyz`/`.cc` lookalike domains, UPI PIN cashback traps, leetspeak, Cyrillic homoglyphs, zero-width characters, and spoofed DLT headers like `AD-HDFC0K`), not sampled carrier traffic.

---

## 2. External Check — UCI SMS Spam Collection

Evaluated on 1,642 messages (1,000 `legit`, 642 `spam`; capped per class from 5,160 deduplicated rows, seed `42`).

| Metric | Raw ML Ensemble | Cipher Hybrid Engine |
|---|---:|---:|
| **3-Class Exact Accuracy** | 98.8% | 95.1% |
| **Binary Accuracy** (`legit` vs `spam`/`scam`) | 98.8% | **98.7%** |
| **Legit False-Positive Rate** | 0.1% (1/1,000) | **0.3% (3/1,000)** |
| **Mean / p95 Latency** | 0.41 / 0.47 ms | 0.82 / 1.15 ms |

The gap between exact (95.1%) and binary (98.7%) accuracy comes from the hybrid engine upgrading aggressive binary `spam` entries (with links, urgency, and financial terms) into `scam`, while keeping 99.7% of legitimate texts clean (`1,013 ALLOW`, `89 FLAG_REVIEW`, `540 BLOCK`).

---

## 3. Original Real-Only Holdout Split (1,179 Messages)

Evaluated strictly on non-synthetic holdout rows (`953 legit`, `223 spam`, `3 scam`).

| Model | Macro F1 | Legit F1 | Spam F1 | Scam F1 |
|---|---:|---:|---:|---:|
| Logistic Regression Baseline (9 features) | 0.6625 | 0.9312 | 0.5563 | 0.5000 |
| LightGBM (9 features) | 0.6697 | 0.9341 | 0.5750 | 0.5000 |
| FastText (word bigrams, cleaned text) | 0.9109 | 0.9880 | 0.9447 | 0.8000 |
| **Stacked Ensemble Meta-Learner** | **0.9131** | **0.9890** | **0.9502** | **0.8000** |

> **Caveat:** Only 3 real `scam` rows exist in this holdout (2 predicted `scam`, 1 `spam`), so scam F1 here is noisy. The 90-case curated benchmark above was built specifically to evaluate modern smishing and evasion recall.

---

## Reproduce & Raw Artifacts

```sh
uv run python scripts/evaluate_benchmark.py   # regenerates results/benchmark_metrics.json
uv run python scripts/evaluate_external.py    # regenerates results/external_benchmark.json
```

Raw JSON files served by `GET /benchmark` and `GET /dashboard-data`:
- [`results/benchmark_metrics.json`](../results/benchmark_metrics.json)
- [`results/external_benchmark.json`](../results/external_benchmark.json)
- [`results/ensemble_metrics.json`](../results/ensemble_metrics.json)
