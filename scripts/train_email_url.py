"""Train email + URL models on held-out splits; write metrics + joblib bundles.

Email: Apache SpamAssassin public corpus (data/external/spamassassin/).
URL: PhiUSIIL (UCI 967) URL+label only, features from url_model.url_features
(no page-content features from the dataset, no fetching).

80/20 stratified split, seed 42. Metrics in results/trained_models_metrics.json
are computed ONLY on the held-out 20% the models were not trained on.
"""

from __future__ import annotations

import csv
import email
import json
import random
import sys
import time
from datetime import datetime, timezone
from email import policy
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.email_model import email_text  # noqa: E402
from cipher.url_model import FEATURE_NAMES, feature_vector  # noqa: E402

SEED = 42
EXT = ROOT / "data/external"


def dedupe(rows):
    seen, conflict = {}, set()
    for text, label in rows:
        key, label = text.strip(), label
        if not key:
            continue
        if key in seen and seen[key] != label:
            conflict.add(key)
        seen[key] = label
    return [(t, l) for t, l in seen.items() if t not in conflict]


def load_email_rows():
    base = EXT / "spamassassin"
    rows = []
    for group_dir in sorted(p for p in base.iterdir() if p.is_dir()):
        label = "spam" if "spam" in group_dir.name else "legit"
        for path in group_dir.rglob("*"):
            if not path.is_file():
                continue
            try:
                msg = email.message_from_bytes(path.read_bytes()[:200_000], policy=policy.default)
                subject = str(msg.get("Subject", "") or "")
                part = msg.get_body(preferencelist=("plain", "html")) if msg.is_multipart() else None
                if part is not None:
                    body = part.get_content()
                elif not msg.is_multipart():
                    body = msg.get_content()
                else:
                    body = ""
                text = email_text(subject, str(body))[:8000]
            except Exception:
                continue
            if text:
                rows.append((text, label))
    return dedupe(rows)


def load_url_rows():
    csv_path = next((EXT / "phi").rglob("*.csv"))
    rows = []
    with csv_path.open(newline="", encoding="utf-8-sig", errors="ignore") as fh:
        reader = csv.DictReader(fh)
        url_col = next(c for c in reader.fieldnames if c.lower() == "url")
        label_col = next(c for c in reader.fieldnames if "label" in c.lower())
        for row in reader:
            url = (row.get(url_col) or "").strip()
            raw = (row.get(label_col) or "").strip()
            if url:
                rows.append((url, "legit" if raw == "1" else "scam"))
    return dedupe(rows)


def report_block(expected, predicted, labels):
    rep = classification_report(expected, predicted, labels=labels, output_dict=True, zero_division=0)
    acc = sum(e == p for e, p in zip(expected, predicted)) / len(expected)
    legit_total = expected.count("legit")
    block = {
        "accuracy": acc,
        "macro_f1": rep["macro avg"]["f1-score"],
        "per_class": {
            label: {
                "precision": rep[label]["precision"],
                "recall": rep[label]["recall"],
                "f1": rep[label]["f1-score"],
                "support": int(rep[label]["support"]),
            }
            for label in labels
        },
        "legit_false_positive_rate": (
            sum(1 for e, p in zip(expected, predicted) if e == "legit" and p != "legit") / legit_total
            if legit_total else 0.0
        ),
    }
    return block


def train_email():
    rows = load_email_rows()
    texts = [t for t, _ in rows]
    labels = [l for _, l in rows]
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=SEED, stratify=labels
    )
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(max_features=60000, ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("lr", LogisticRegression(max_iter=1000, C=4.0, class_weight="balanced")),
    ])
    pipe.fit(X_train, y_train)
    started = time.perf_counter()
    sample = X_test[:300]
    for text in sample:
        pipe.predict_proba([text])
    latency = (time.perf_counter() - started) * 1000 / len(sample)
    metrics = report_block(y_test, list(pipe.predict(X_test)), ["legit", "spam"])
    metrics.update({
        "total_rows_deduplicated": len(rows),
        "test_cases": len(X_test),
        "train_cases": len(X_train),
        "latency_ms_avg": latency,
    })
    out = ROOT / "models/email_model.joblib"
    joblib.dump(pipe, out)
    print(f"email: test={len(X_test)} acc={metrics['accuracy']:.3f} macroF1={metrics['macro_f1']:.3f} "
          f"legit_fp={metrics['legit_false_positive_rate']:.3f} saved {out}")
    return metrics


GENERIC_PATHS = [
    "/", "/about", "/products/item-42", "/search?q=example", "/index.html",
    "/blog/hello-world", "/account/signin", "/help/support", "/pricing?plan=pro",
    "/watch?v=dQw4w9WgXcQ",
]


def load_tranco_legit(limit: int = 60000) -> list[str]:
    """Legit deep links from Tranco top domains.

    PhiUSIIL's legit side is only bare www homepages (0% queries, 0% deep
    paths), which teaches shortcuts (path/query == phishing). Tranco
    variants with generic paths/queries debias that while staying honest:
    top-list domains are legit regardless of path.
    """
    import urllib.request
    import zipfile

    zip_path = EXT / "tranco.zip"
    if not zip_path.exists():
        EXT.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve("https://tranco-list.eu/top-1m.csv.zip", zip_path)
    with zipfile.ZipFile(zip_path) as zf:
        lines = zf.read(zf.namelist()[0]).decode().splitlines()
    domains = [line.split(",", 1)[1].strip() for line in lines[:limit] if "," in line]
    out = []
    for i, domain in enumerate(domains):
        out.append(f"https://{domain}")
        out.append(f"https://www.{domain}{GENERIC_PATHS[i % len(GENERIC_PATHS)]}")
    return out


def train_url():
    import lightgbm as lgb

    rows = load_url_rows()
    legit = [u for u, label in rows if label == "legit"]
    phish = [(u, label) for u, label in rows if label == "scam"]
    tranco = load_tranco_legit()
    rng = random.Random(SEED)
    combined_legit = legit + tranco
    rng.shuffle(combined_legit)
    # Balance roughly with the phishing side; keep some homepage legit.
    combined_legit = combined_legit[: int(len(phish) * 1.2)]
    rows = [(u, "legit") for u in combined_legit] + phish
    rows = dedupe(rows)
    rng.shuffle(rows)
    print(f"url: {len(rows)} deduped rows, extracting features...")
    X = np.array([feature_vector(u) for u, _ in rows], dtype=np.float32)
    y = np.array([1 if label == "scam" else 0 for _, label in rows])
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y
    )
    model = lgb.LGBMClassifier(
        n_estimators=300, learning_rate=0.06, num_leaves=63, n_jobs=-1, random_state=SEED, verbose=-1
    )
    model.fit(X_train, y_train)
    proba = model.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(int)
    labels = ["legit", "scam"]
    expected = ["scam" if v else "legit" for v in y_test]
    predicted = ["scam" if v else "legit" for v in pred]
    metrics = report_block(expected, predicted, labels)
    # latency on a small slice via the publicpredict path
    from cipher.url_model import UrlModel

    helper = UrlModel({"model": model, "threshold": 0.5})
    sample_urls = [u for u, _ in rows[:300]]
    started = time.perf_counter()
    for url in sample_urls:
        helper.predict(url)
    latency = (time.perf_counter() - started) * 1000 / len(sample_urls)
    metrics.update({
        "total_rows_deduplicated": len(rows),
        "test_cases": int(len(X_test)),
        "train_cases": int(len(X_train)),
        "features": FEATURE_NAMES,
        "latency_ms_avg": latency,
        "scam_recall": metrics["per_class"]["scam"]["recall"],
    })
    out = ROOT / "models/url_model.joblib"
    joblib.dump({"model": model, "threshold": 0.5, "features": FEATURE_NAMES}, out)
    print(f"url: test={len(X_test)} acc={metrics['accuracy']:.3f} macroF1={metrics['macro_f1']:.3f} "
          f"scam_recall={metrics['scam_recall']:.3f} legit_fp={metrics['legit_false_positive_rate']:.3f} saved {out}")
    return metrics


def main():
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "split": "80/20 stratified, metrics on held-out 20% only",
        "email": {
            "source": "Apache SpamAssassin public corpus",
            "model": "TF-IDF (1-2 gram, 60k features) + Logistic Regression",
            **train_email(),
        },
        "url": {
            "source": "PhiUSIIL phishing URLs (UCI 967) + Tranco top-60k legit domains (bare/www/path/query variants, debiasing PhiUSIIL's homepage-only legit side)",
            "model": "LightGBM on URL-string features (cipher.url_model.url_features)",
            **train_url(),
        },
    }
    out = ROOT / "results/trained_models_metrics.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
