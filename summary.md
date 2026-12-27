# Cipher / ScamShield — Architecture & ML Summary

Scope: everything outside `venv/`, `.venv/`, `node_modules/`, and `dist/`. That covers `src/cipher/*`, `scripts/*`, `tests/*`, `dashboard/src/*`, the Docker files, `data/*`, `models/*` and `results/*`.

## 1. System purpose

Cipher is an SMS classifier that sorts messages into three classes: `legit`, `spam` and `scam`. The data is Indian and English SMS. The package is `cipher`; the product name is "ScamShield".

The pipeline has these stages:

1. Dataset build: two real datasets plus synthetic augmentation to 500k rows.
2. PySpark feature extraction into a partitioned Parquet store.
3. Four models: a logistic-regression baseline, LightGBM, FastText, and a stacked ensemble.
4. A FastAPI scoring service.
5. Two dashboards: a React/TypeScript one and a legacy Streamlit one.
6. Docker Compose packaging.

## 2. Architecture

```mermaid
flowchart TD
  A["UCI SMS Spam (5.5k) + Kaggle India SMS (2.2k)"] --> B["data.py: label map, 70/15/15 stratified split, synthetic augmentation"]
  B --> C["combined_labeled (500k rows: source x split)"]
  C --> D["spark_job.py: UDFs from features.py"]
  D --> E["data/features parquet partitioned by source/split"]
  E --> F["baseline.py: LogReg"]
  E --> G["lightgbm_model.py: LGBM on 9 features"]
  E --> H["fasttext_model.py: FastText on clean_text"]
  G --> I["ensemble.py: LogReg meta-learner, fit on real val"]
  H --> I
  I --> J["api.py: FastAPI /score /health /dashboard-data"]
  F & G & H & I --> K["results/*.json"]
  K --> J
  J --> L["React + Recharts dashboard"]
  K --> M["Streamlit dashboard.py"]
```

Design principles that show up in the code:

- **Honest evaluation.** Real rows are split 70/15/15 before any augmentation. Synthetic rows are `split=train` only. All reported metrics use `source=real, split=test` (1,179 rows).
- **Deterministic and reproducible.** Message IDs are SHA-256-derived UUIDs. Seeds are 42. Synthetic variation comes from arithmetic on the variant index, not from an RNG, so it is safe under multiprocessing.
- **One source of truth for features.** `features.py` holds pure functions. The Spark UDFs and the real-time API both use them, which prevents training/serving skew on the feature side.
- **Batch/online split.** Spark is used offline. The API loads models once in the FastAPI `lifespan` and scores one message at a time, with measured latency of about 2–3 ms.

## 3. Module-by-module method reference

### 3.1 `src/cipher/data.py` — Milestone 1 (data acquisition, labelling, augmentation)

| Method | What it does |
|---|---|
| `stable_message_id(text, source, row)` | Builds a deterministic UUID from SHA-256 of `source:row:text`. |
| `map_binary_label(raw, text)` | Maps `ham` to `legit`. A binary spam message becomes `scam` only if it has a URL, an urgency keyword and a financial keyword. Otherwise it becomes `spam`. This is a heuristic proxy for 3-way ground truth, as documented in `data/labeling_notes.md`. |
| `load_uci(path)` | Reads the tab-separated UCI file into row dicts. |
| `load_kaggle(path)` | Reads the Kaggle CSV (`Msg`, `Label` columns) and skips blank messages. |
| `target_counts(total)` | Applies the 70/20/10 class ratios (350k / 100k / 50k at 500k rows). Rounding remainder goes to `legit`. |
| `assign_real_splits(rows)` | Sorts each class by `message_id` and slices it 70/15/15 into train/val/test. This is deterministic and stratified. |
| `_replace_entities(text, label, variant)` | Rewrites a real template. It swaps in URLs (short ones for scam), ₹ amounts, bank names and sender prefixes. It appends "Verify at…", "Never share OTP…", "Ref…" and "Offer code…" suffixes depending on the class. It applies `o`→`0` obfuscation every 10th variant and an emoji every 17th. |
| `_generate_one(args)` | A top-level (picklable) function that builds one synthetic row. |
| `synthetic_rows(train_rows, required)` | Uses only real **train** rows as templates. It distributes variants evenly across templates with a per-template cap, generates them in a multiprocessing pool (up to 8 workers), then deduplicates by SHA-256 of the text. |
| `write_combined_dataset(...)` | Orchestrates the load, split, augmentation and output. It raises if the real set exceeds the targets. It writes Parquet and returns the target counts. |
| `read_combined_dataset(path)` | Generator that yields rows from the dataset. |

### 3.2 `src/cipher/features.py` — pure feature functions

| Function | Output |
|---|---|
| `clean_text` | NFKC normalisation, lowercase, whitespace collapse. This is the FastText input. |
| `has_url` / `num_urls` | URL regex presence / count. The regex covers `http(s)://`, `www.`, `bit.ly`, `tinyurl.com` and `rb.gy`. |
| `url_is_shortened` | Matches the shortener domains only. |
| `urgency_score` | Count of distinct urgency keywords (`urgent`, `immediately`, `hurry`, `expire(d)`, `blocked`, `suspend`, `verify`). |
| `has_otp_request` | Regex for a verb (share, send, enter, verify, …) within 40 characters of `otp`, `pin` or `cvv`, in either order. |
| `has_currency_amount` | Matches ₹, $, Rs, INR or USD followed by a number. |
| `sender_id_pattern` | Looks for a leading prefix: `XX-ABCD:` gives `alphanumeric_dlt`, `+91…:` gives `numeric`, anything else gives `unknown`. |
| `message_length` | Character count. |
| `special_char_ratio` | Fraction of characters that are neither alphanumeric nor whitespace. |

### 3.3 `src/cipher/spark_job.py` — Milestone 2 (distributed feature store)

- `feature_dataframe(input_path, spark)` reads the Parquet input and adds `clean_text` plus the 9 feature columns, each through a Python UDF. It keeps `source` and `split` untouched.
- `run_feature_job(input, output)` sets `PYTHONPATH`, `PYSPARK_PYTHON` and `PYSPARK_DRIVER_PYTHON`. It runs Spark in `local[*]` mode and writes Parquet `partitionBy(source, split)`. It stops the session in a `finally` block.

### 3.4 `src/cipher/baseline.py` — Milestone 3

- `load_train_and_real_test` loads the train split and the real test slice.
- `baseline_pipeline` is a `ColumnTransformer` followed by `LogisticRegression`. The preprocessor is `StandardScaler` on the 8 numeric features plus `OneHotEncoder` on `sender_id_pattern`. The classifier uses `class_weight="balanced"` and `max_iter=1000`.
- `train_and_evaluate` fits on all train rows (real plus synthetic), evaluates on real test, and writes `results/baseline_metrics.json`.

### 3.5 `src/cipher/lightgbm_model.py` — Milestone 4

- `load_splits` loads train, real val and real test. It casts `sender_id_pattern` to a fixed `pd.Categorical`.
- `lightgbm_model` returns `LGBMClassifier` with multiclass objective, 300 estimators, learning rate 0.05, 31 leaves and balanced class weights.
- `train_and_evaluate` fits with `multi_logloss` early stopping (30 rounds) on **real val**. It stopped at iteration 61. It saves the model with `joblib` and writes the metrics.

### 3.6 `src/cipher/fasttext_model.py` — Milestone 5

- `_patch_fasttext_predict` monkey-patches `fasttext`'s `predict` to use `np.asarray` instead of `np.array(copy=False)`, which fails on NumPy 2.x.
- `load_splits` loads `clean_text` and label for train, real val and real test.
- `write_fasttext_file` writes the `__label__x text` supervised format to `data/fasttext/*.txt`.
- `train_and_evaluate` trains `fasttext.train_supervised` with `dim=100, epoch=25, lr=0.1, wordNgrams=2, bucket=200000, loss=softmax, thread=1, seed=42`. It evaluates on real test, runs `model.test` on val, and saves `models/fasttext.bin`.
- **Duplication:** the root-level `fasttext_model.py` and `lightgbm_model.py` copies are stray duplicates of the ones in `src/cipher`. The FastText copy is byte-identical. They should be removed.

### 3.7 `src/cipher/ensemble.py` — Milestone 6 (stacking and inference)

| Method | Purpose |
|---|---|
| `extract_features_dict(text)` | Computes the 9 raw features for a single message at serving time. |
| `extract_features_df(df)` | Selects the feature columns and fixes the categorical dtype for LightGBM. |
| `get_lgb_probabilities(model, df)` | Calls `predict_proba` and reorders the columns to `LABELS` order (legit, spam, scam). |
| `get_fasttext_probabilities(model, texts)` | Cleans each text, calls `predict(k=3)` and maps the results to the same label order. It loops per row. |
| `prepare_meta_features(...)` | Builds `[lgb_probs(3) | ft_probs(3) | scaled(urgency_score, has_otp_request, url_is_shortened)]`, which is 9 columns. Only the three signals are scaled. |
| `EnsemblePredictor.predict_single` | Scores one message. It returns the prediction, probabilities, heuristic `top_signals` and `latency_ms`. |
| `EnsemblePredictor.predict_batch` | Vectorised scoring for evaluation. |
| `train_and_evaluate_ensemble(...)` | Loads the full base models, computes their probabilities on **real val**, and fits a balanced `LogisticRegression` meta-learner plus scaler on them. It evaluates on real test and saves `meta_learner.joblib` and the metrics. |
| `load_ensemble(...)` | Factory that rebuilds an `EnsemblePredictor` from the artifacts. |

### 3.8 `src/cipher/api.py` — Milestones 8 and 9 (serving)

- `lifespan` loads the ensemble and the dashboard JSON once at startup into `app.state`.
- `load_dashboard_data` validates that the 8 result files exist and flattens the per-model metrics.
- CORS is restricted to `CORS_ALLOWED_ORIGIN`, which defaults to `http://localhost:5173`.
- Endpoints:
  - `GET /health` returns `{status: ok}`.
  - `POST /score` takes a `ScoreRequest` with `message` of 1–2000 characters and rejects whitespace-only input with HTTP 422. It returns a `ScoreResponse`.
  - `GET /dashboard-data` returns the precomputed analytics.

### 3.9 `src/cipher/dashboard.py` — Streamlit dashboard

- `load_feature_data`, `load_metrics_files` and `get_lgb_feature_importance` are cached with `st.cache_data`.
- `main` renders 5 panels: class distribution, feature importance, model comparison, ensemble per-class table and latency. The latency panel uses hard-coded numbers (2.33, 4.80 and 7.20 ms) rather than `latency_percentiles.json`.

### 3.10 `scripts/`

- `build_dataset.py`, `run_feature_job.py` and `train_{baseline,lightgbm,fasttext,ensemble}.py` are thin wrappers around the module functions.
- `generate_dashboard_data.py` precomputes the class distribution, LightGBM feature importance, the ensemble confusion matrix, and latency percentiles. For latency it warms up on 10 messages and then times 200 real test messages.
- `verify_stack.py`, `try_message.py` and `verify_stack.sh` (empty) are smoke and manual checks.

### 3.11 `dashboard/` (React 19 + TS + Vite + Recharts)

| File | Role |
|---|---|
| `App.tsx` | Fetches `/dashboard-data` and lays out the panels. |
| `TestLivePanel.tsx` | Form that POSTs to `/score`. It renders a badge, probabilities and a `top_signals` explanation. |
| `MetricsTable`, `ConfusionMatrix`, `ClassDistributionChart`, `FeatureImportanceChart`, `LatencyPanel` | Visual components. |
| `__tests__/` | Vitest and Testing Library tests. |

`TestLivePanel` displays fixed "contribution" values such as `+0.35` for each signal. These are static UI copy, not model-derived attributions.

### 3.12 Tests and infrastructure

- **Tests:** `tests/` has unit tests per feature function, plus data integrity, split leakage, API, model inference, Spark integration, baseline, LightGBM data and FastText data tests.
- **Dockerfile:** `python:3.11-slim` plus a JRE and build tools, using `uv sync --frozen`. It serves with uvicorn.
- **docker-compose:** `spark-job` (run once), `api` (with a healthcheck) and `dashboard`.

## 4. Architecture review (senior-engineer findings)

**Strengths**
- Leakage-aware design: the split happens before augmentation and the test set is real only.
- Shared feature code between training and serving.
- Clean artifact separation, and a low-latency CPU model stack.

**Risks and issues**
1. **Labels are heuristic.** `scam` is a rule over URL, urgency and financial keywords. Only **15 real scam messages** exist, and the test set has **3**. A model that scores well on scam may just be recovering the rule.
2. **Synthetic data dominates.** 98% of rows (500k of 7.8k real) are template rewrites of the real training rows. Class priors are artificial: real data is about 81% legit, 19% spam and 0.2% scam. Synthetic messages carry sender prefixes, shortened URLs and "Ref/Offer code" suffixes that real messages mostly lack.
3. **Feature models don't transfer.** The baseline and LightGBM score about 0.66 and 0.67 macro-F1, with spam recall near 0.40. They learn synthetic artifacts. For example `sender_id_pattern` is almost always `unknown` in real data. `num_urls` has zero importance.
4. **Evaluation noise.** The scam F1 is based on 3 samples, so one message moves it by ±0.2 to 0.3. The ensemble's 0.913 against FastText's 0.911 is not statistically meaningful.
5. **Reuse of validation data.** LightGBM early-stops on real val, and the meta-learner is fitted on the same real val (1,175 rows with only about 3 scam). That can make the stacker unstable on the scam class. The `n_splits=5` parameter of `train_and_evaluate_ensemble` is unused, and the README's "out-of-fold" claim does not match the code.
6. **Duplication.** `ensemble.py` and `fasttext_model.py` each carry a copy of the monkey patch, and the root-level model files are duplicates.
7. **Doc and code drift.**
   - `data/README.md` says CSV, but `build_dataset.py` writes `.parquet`. The CSV on disk (91 MB) looks stale, and it has CRLF line endings.
   - The Streamlit latency numbers are hard-coded.
   - The `dashboard/.env` file is committed.
   - There is no git history yet.
8. **Performance.** `get_fasttext_probabilities` loops per row. The Spark UDFs are Python UDFs, which is fine at 500k rows but slow beyond that. The FastText `thread=1` setting keeps training deterministic but slow.
9. **Packaging.** Both `venv/` (Python 3.14) and `.venv/` (3.11) exist, which is confusing. The `models/` directory holds a 113 MB FastText binary and should use Git LFS or a model registry.

## 5. Model analysis — how the results were obtained

**Evaluation protocol.** All four models train on the train split (real plus synthetic, 7.8k real, plus 492k synthetic) and are scored on the real test slice (953 legit, 223 spam, 3 scam).

| Model | Input | Macro-F1 | Legit F1 | Spam F1 | Scam F1 |
|---|---|---|---|---|---|
| Baseline LogReg | 9 engineered features | 0.662 | 0.931 | 0.556 | 0.500 |
| LightGBM | 9 engineered features | 0.670 | 0.934 | 0.575 | 0.500 |
| FastText | cleaned text, word bigrams | 0.911 | 0.988 | 0.945 | 0.800 |
| **Stacked ensemble** | probabilities of both models + 3 scaled signals | **0.913** | 0.989 | 0.950 | 0.800 |

Latency p50/p95/p99 is 2.31 / 2.71 / 3.15 ms, against a budget of under 10 ms.

**Ensemble confusion matrix** (rows are true, columns are predicted, in legit/spam/scam order):

| True \ Predicted | legit | spam | scam |
|---|---|---|---|
| legit | 945 | 8 | 0 |
| spam | 13 | 210 | 0 |
| scam | 0 | 1 | 2 |

**Interpretation**
- **Text beats hand-made features by a wide margin.** FastText with word bigrams and subword buckets gets spam F1 of 0.945. The 9 features lose spam recall (0.40) because they miss the lexical vocabulary of spam, such as "free", "win", "claim" and "txt".
- **LightGBM adds only 0.007 macro-F1 over logistic regression.** The signal is feature-limited, not model-limited. Its top features are `message_length` (2297) and `special_char_ratio` (1851). They are generic and look more like proxies for synthetic-template artifacts than fraud semantics. `num_urls` contributes nothing.
- **The ensemble's gain is small.**
  - It lifts spam precision and recall slightly.
  - It reaches 0.8 on scam, the same as FastText, and in both cases the number comes from 2 of 3 scam messages.
  - The practical benefit of stacking is calibrated probabilities and explainable `top_signals`, not accuracy.
- **Strengths of the final model:** legit and spam are classified reliably (F1 0.99 and 0.95). Latency is excellent.
- **Weaknesses:** the scam class cannot be validated at this sample size. Real-world scam recall is unknown, and it may fall on novel phishing text not covered by the templates.

**Recommended next steps**
1. Collect and hand-label at least a few hundred real scam messages. Replace the keyword-rule labels with human labels.
2. Report confidence intervals (bootstrap) and use stratified k-fold over real data.
3. Fit the stacker on out-of-fold predictions, or on a held-out set larger than the validation set.
4. Down-weight synthetic data and test the effect of removing it. Try TF-IDF + LogReg and a small transformer such as DistilBERT or IndicBERT as stronger baselines.
5. Share one patch module, delete the duplicated files, and remove the hard-coded dashboard values.

## 6. Five-line summary

1. Cipher is an SMS classifier (legit, spam, scam). It builds a 500k-row dataset from 7.8k real UCI and Kaggle messages plus template-based synthetic rows, with the real data split before augmentation.
2. PySpark UDFs extract 9 engineered signals into a Parquet store, which feeds a logistic-regression baseline, LightGBM and FastText.
3. A balanced logistic-regression meta-learner stacks LightGBM and FastText probabilities plus 3 signals, and the ensemble is served through FastAPI (about 2.3 ms) and a React/Streamlit dashboard in Docker.
4. On 1,179 real test messages the macro-F1 is 0.66 for the baseline, 0.67 for LightGBM, 0.911 for FastText and 0.913 for the ensemble. Text modelling is what drives performance.
5. The `scam` label is heuristic, with only 15 real examples (3 in test), and synthetic data dominates training. The headline scam and ensemble gains are therefore statistically weak, so real labelled scam data and out-of-fold stacking are the priority.
