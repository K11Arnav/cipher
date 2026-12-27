"""Milestone 5 FastText model trained on cleaned SMS text."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import fasttext
import pandas as pd
from sklearn.metrics import classification_report, f1_score

from cipher._fasttext_patch import patch_fasttext_predict


patch_fasttext_predict()


LABELS = ("legit", "spam", "scam")
LABEL_PREFIX = "__label__"


def load_splits(feature_path: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Load locked training data plus real-only validation and test rows."""
    data = pd.read_parquet(feature_path)
    train = data.loc[data["split"] == "train", ["clean_text", "label"]].copy()
    real_val = data.loc[(data["source"] == "real") & (data["split"] == "val"), ["clean_text", "label"]].copy()
    real_test = data.loc[(data["source"] == "real") & (data["split"] == "test"), ["clean_text", "label"]].copy()
    return train, real_val, real_test


def write_fasttext_file(rows: pd.DataFrame, path: Path) -> None:
    """Write FastText's required label-first supervised training format."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows.itertuples(index=False):
            handle.write(f"{LABEL_PREFIX}{row.label} {row.clean_text}\n")


def train_and_evaluate(
    feature_path: Path, train_path: Path, validation_path: Path, model_path: Path, metrics_path: Path
) -> dict[str, object]:
    """Fit FastText on train-only text and report real-only validation/test metrics."""
    train, real_val, real_test = load_splits(feature_path)
    write_fasttext_file(train, train_path)
    write_fasttext_file(real_val, validation_path)
    model = fasttext.train_supervised(
        input=str(train_path), dim=100, epoch=25, lr=0.1, wordNgrams=2, bucket=200_000, loss="softmax", thread=1, seed=42,
        verbose=0,
    )
    predictions = [model.predict(text, k=1)[0][0].removeprefix(LABEL_PREFIX) for text in real_test["clean_text"]]
    report = classification_report(real_test["label"], predictions, labels=LABELS, output_dict=True, zero_division=0)
    validation_rows, validation_precision, validation_recall = model.test(str(validation_path))
    metrics: dict[str, object] = {
        "training_rebalancing": "none; the locked PRD class distribution is retained",
        "evaluation_slice": {"source": "real", "split": "test", "rows": len(real_test)},
        "validation_slice": {"source": "real", "split": "val", "rows": validation_rows,
                             "fasttext_precision_at_1": validation_precision, "fasttext_recall_at_1": validation_recall},
        "macro_f1": f1_score(real_test["label"], predictions, labels=LABELS, average="macro", zero_division=0),
        "per_class": {label: report[label] for label in LABELS},
    }
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    model.save_model(str(model_path))
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics
