"""Evaluate Cipher on external labeled datasets it was NOT trained on.

Datasets (downloaded to data/external/, see results/external_benchmark.json
for sources/licenses):
  - UCI SMS Spam Collection (ham->legit, spam->spam), deduped.
  - PhiUSIIL phishing URL dataset (UCI 967): URL-only scoring via the
    link checker; phish->scam, legit->legit, UNKNOWN counted separately.
  - Enron-Spam corpus: subject+body as text, ham->legit, spam->spam.

Samples are seeded and capped per class so runs are reproducible and fast.
Writes results/external_benchmark.json (served merged into GET /benchmark).
"""

from __future__ import annotations

import csv
import json
import random
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import classification_report, confusion_matrix

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.engine import ScamShieldEngine  # noqa: E402
from cipher.ensemble import LABELS, load_ensemble  # noqa: E402
from cipher.storage import ScamShieldStore  # noqa: E402

EXT = ROOT / "data/external"
SEED = 42
CAP_PER_CLASS = 1000


def sample(rows: list[tuple[str, str]], cap: int = CAP_PER_CLASS) -> list[tuple[str, str]]:
    """rows: (text, label). Stratified cap, seeded."""
    rng = random.Random(SEED)
    by_label: dict[str, list[tuple[str, str]]] = {}
    for row in rows:
        by_label.setdefault(row[1], []).append(row)
    out = []
    for label, items in sorted(by_label.items()):
        rng.shuffle(items)
        out.extend(items[:cap])
    rng.shuffle(out)
    return out


def dedupe(rows: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: dict[str, str] = {}
    conflicting = set()
    for text, label in rows:
        key = text.strip()
        if not key:
            continue
        if key in seen and seen[key] != label:
            conflicting.add(key)
        seen[key] = label
    return [(t, l) for t, l in seen.items() if t not in conflicting]


def load_sms() -> list[tuple[str, str]]:
    path = EXT / "sms_uci/SMSSpamCollection"
    rows = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "\t" not in line:
            continue
        label, text = line.split("\t", 1)
        rows.append((text.strip(), "legit" if label == "ham" else "spam"))
    return dedupe(rows)


def load_urls() -> list[tuple[str, str]]:
    csvs = list((EXT / "phi").rglob("*.csv"))
    if not csvs:
        return []
    rows = []
    with csvs[0].open(newline="", encoding="utf-8", errors="ignore") as fh:
        reader = csv.DictReader(fh)
        url_col = next(c for c in reader.fieldnames if c.lower() == "url")
        label_col = next(c for c in reader.fieldnames if "label" in c.lower())
        for row in reader:
            url = (row.get(url_col) or "").strip()
            raw = (row.get(label_col) or "").strip()
            if not url:
                continue
            # PhiUSIIL: label 1 = legitimate, 0 = phishing.
            rows.append((url, "legit" if raw == "1" else "scam"))
    return dedupe(rows)


def load_email_spamassassin() -> list[tuple[str, str]]:
    """Apache SpamAssassin public corpus: subject + body text per message."""
    import email
    from email import policy

    base = EXT / "spamassassin"
    if not base.exists():
        return []
    rows = []
    for group_dir in sorted(p for p in base.iterdir() if p.is_dir()):
        label = "spam" if "spam" in group_dir.name else "legit"
        for path in group_dir.rglob("*"):
            if not path.is_file():
                continue
            try:
                msg = email.message_from_bytes(path.read_bytes()[:200_000], policy=policy.default)
                subject = str(msg.get("Subject", "") or "")
                body = ""
                if msg.is_multipart():
                    part = msg.get_body(preferencelist=("plain", "html"))
                    body = part.get_content() if part else ""
                else:
                    try:
                        body = msg.get_content()
                    except Exception:
                        body = ""
                text = (subject + "\n" + str(body)).strip()
            except Exception:
                continue
            if text:
                rows.append((text[:4000], label))
    return dedupe(rows)


def load_email() -> list[tuple[str, str]]:
    csvs = [p for p in (EXT / "enron").rglob("*.csv")] if (EXT / "enron").exists() else []
    if not csvs:
        return []
    rows = []
    with csvs[0].open(newline="", encoding="utf-8", errors="ignore") as fh:
        reader = csv.DictReader(fh)
        fields = [c.lower() for c in reader.fieldnames or []]
        label_col = next((c for c in reader.fieldnames if c.lower() in ("label", "spam", "is_spam")), None)
        text_cols = [c for c in reader.fieldnames if c and c.lower() in ("subject", "message", "body", "text")]
        if not label_col or not text_cols:
            return []
        for row in reader:
            text = "\n".join((row.get(c) or "").strip() for c in text_cols).strip()
            raw = (row.get(label_col) or "").strip().lower()
            if not text:
                continue
            label = "spam" if raw in ("1", "spam", "true", "yes") else "legit"
            rows.append((text[:4000], label))
    return dedupe(rows)


def summarize(expected: list[str], predicted: list[str], scores: list[dict[str, Any]], labels: list[str]) -> dict[str, Any]:
    report = classification_report(expected, predicted, labels=labels, output_dict=True, zero_division=0)
    latency = [float(s.get("latency_ms", 0)) for s in scores]
    accuracy = sum(e == p for e, p in zip(expected, predicted)) / len(expected) if expected else 0.0
    return {
        "accuracy": float(report.get("accuracy", accuracy)),
        "macro_f1": report["macro avg"]["f1-score"],
        "per_class": {
            label: {
                "precision": report[label]["precision"],
                "recall": report[label]["recall"],
                "f1": report[label]["f1-score"],
                "support": int(report[label]["support"]),
            }
            for label in labels
        },
        "confusion": {
            "labels": labels,
            "matrix": confusion_matrix(expected, predicted, labels=labels).tolist(),
        },
        "latency_ms": {
            "avg": float(np.mean(latency)) if latency else 0.0,
            "p50": float(np.percentile(latency, 50)) if latency else 0.0,
            "p95": float(np.percentile(latency, 95)) if latency else 0.0,
        },
    }


def eval_text(engine, ensemble, rows, name, source):
    sampled = sample(rows)
    expected = [label for _, label in sampled]
    hybrid, raw_scores = [], []
    for text, _ in sampled:
        hybrid.append(engine.score(text, record_audit=False))
        raw_scores.append(ensemble.predict_single(text))
    labels = [label for label in LABELS if label in set(expected)]
    hp = [s["prediction"] for s in hybrid]

    def binary_accuracy(preds: list[str]) -> float:
        # Legit vs not-legit: spam predicted as scam (or vice versa) still
        # counts as correctly keeping a bad message out.
        return sum((e == "legit") == (p == "legit") for e, p in zip(expected, preds)) / len(expected)
    legit_total = expected.count("legit")
    result = {
        "name": name,
        "source": source,
        "mode": "message",
        "total_cases": len(sampled),
        "class_counts": {label: expected.count(label) for label in labels},
        "deduplicated_total": len(rows),
        "hybrid": summarize(expected, hp, hybrid, labels),
        "raw_ml": summarize(expected, [s["prediction"] for s in raw_scores], raw_scores, labels),
        "hybrid_binary_accuracy": binary_accuracy(hp),
        "raw_ml_binary_accuracy": binary_accuracy([s["prediction"] for s in raw_scores]),
        "legit_false_positive_rate": (
            sum(1 for e, p in zip(expected, hp) if e == "legit" and p != "legit") / legit_total
            if legit_total else 0.0
        ),
        "verdict_distribution": {
            v: sum(1 for s in hybrid if s["verdict"] == v) for v in ("ALLOW", "FLAG_REVIEW", "BLOCK")
        },
    }
    print(f"{name}: n={len(sampled)} hybrid_acc={result['hybrid']['accuracy']:.3f} "
          f"raw_ml_acc={result['raw_ml']['accuracy']:.3f} legit_fp={result['legit_false_positive_rate']:.3f}")
    return result


def eval_urls(engine, rows):
    sampled = sample(rows)
    expected, predicted, scores, unknown = [], [], [], 0
    caught = 0
    for url, label in sampled:
        score = engine.score(url, record_audit=False)
        scores.append(score)
        links = score.get("url_analysis", {}).get("links", [])
        verdict = links[0]["verdict"] if links else "UNKNOWN"
        if verdict == "UNKNOWN":
            unknown += 1
            pred = "unknown"
        elif verdict in ("LIKELY_SCAM", "SUSPICIOUS"):
            pred = "scam"
        else:
            pred = "legit"
        expected.append(label)
        predicted.append(pred)
        if label == "scam" and pred == "scam":
            caught += 1
    known = [(e, p) for e, p in zip(expected, predicted) if p != "unknown"]
    summary = summarize(
        [e for e, _ in known], [p for _, p in known], scores, ["legit", "scam"]
    ) if known else {}
    phish_total = expected.count("scam")
    legit_total = expected.count("legit")
    print(f"PhiUSIIL URLs: n={len(sampled)} unknown={unknown} scam_recall={caught}/{phish_total}")
    return {
        "name": "PhiUSIIL phishing URLs (UCI 967)",
        "source": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset (CC BY 4.0)",
        "mode": "link_only",
        "total_cases": len(sampled),
        "class_counts": {"legit": legit_total, "scam": phish_total},
        "deduplicated_total": len(rows),
        "unknown_destination": unknown,
        "unknown_rate": unknown / len(sampled) if sampled else 0.0,
        "scam_recall": caught / phish_total if phish_total else 0.0,
        "legit_false_positive_rate": (
            sum(1 for e, p in zip(expected, predicted) if e == "legit" and p == "scam") / legit_total
            if legit_total else 0.0
        ),
        "hybrid": summary,
        "note": "Accuracy/F1 computed over links with a known destination; UNKNOWN excluded and counted above.",
    }


def main() -> None:
    ensemble = load_ensemble(
        ROOT / "models/lightgbm.joblib",
        ROOT / "models/fasttext.bin",
        ROOT / "models/meta_learner.joblib",
    )
    engine = ScamShieldEngine(ensemble, ScamShieldStore(":memory:"))
    datasets = []

    sms_path = EXT / "sms_uci/SMSSpamCollection"
    if sms_path.exists():
        datasets.append(eval_text(
            engine, ensemble, load_sms(), "UCI SMS Spam Collection",
            "https://archive.ics.uci.edu/dataset/228/sms+spam+collection (CC BY 4.0)",
        ))

    email_rows = load_email_spamassassin() or load_email()
    if email_rows:
        datasets.append(eval_text(
            engine, ensemble, email_rows, "SpamAssassin email corpus",
            "Apache SpamAssassin public corpus (https://spamassassin.apache.org/old/publiccorpus/)",
        ))

    url_rows = load_urls()
    if url_rows:
        datasets.append(eval_urls(engine, url_rows))

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "cap_per_class": CAP_PER_CLASS,
        "note": (
            "External datasets Cipher was not trained on. SMS/email spam map to "
            "Cipher's spam class; no scam class exists in those corpora, so scam "
            "recall is only measurable on the URL dataset (phishing -> scam)."
        ),
        "datasets": datasets,
    }
    out = ROOT / "results/external_benchmark.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out} with {len(datasets)} dataset(s)")


if __name__ == "__main__":
    main()
