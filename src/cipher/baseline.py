"""Milestone 3 engineered-feature logistic-regression baseline."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


LABELS = ("legit", "spam", "scam")
NUMERIC_FEATURES = (
    "has_url",
    "url_is_shortened",
    "num_urls",
    "urgency_score",
    "has_otp_request",
    "has_currency_amount",
    "message_length",
    "special_char_ratio",
)
CATEGORICAL_FEATURES = ("sender_id_pattern",)
FEATURE_COLUMNS = (*NUMERIC_FEATURES, *CATEGORICAL_FEATURES)


def load_train_and_real_test(feature_path: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load the locked train data and the real-only test set without reshuffling."""
    data = pd.read_parquet(feature_path)
    train = data.loc[data["split"] == "train"].copy()
    real_test = data.loc[(data["source"] == "real") & (data["split"] == "test")].copy()
    return train, real_test


def baseline_pipeline() -> Pipeline:
    """Create the fair engineered-feature baseline with train-fitted preprocessing."""
    preprocessor = ColumnTransformer(
        transformers=(
            ("numeric", StandardScaler(), list(NUMERIC_FEATURES)),
            ("sender", OneHotEncoder(handle_unknown="ignore"), list(CATEGORICAL_FEATURES)),
        )
    )
    return Pipeline(
        steps=(
            ("preprocessor", preprocessor),
            (
                "model",
                LogisticRegression(max_iter=1000, random_state=42, class_weight="balanced"),
            ),
        )
    )


def train_and_evaluate(feature_path: Path, metrics_path: Path) -> dict[str, object]:
    """Fit on all pre-assigned training rows and save real-only holdout metrics."""
    train, real_test = load_train_and_real_test(feature_path)
    model = baseline_pipeline()
    model.fit(train.loc[:, FEATURE_COLUMNS], train["label"])
    predictions = model.predict(real_test.loc[:, FEATURE_COLUMNS])
    report = classification_report(
        real_test["label"], predictions, labels=LABELS, output_dict=True, zero_division=0
    )
    metrics: dict[str, object] = {
        "evaluation_slice": {"source": "real", "split": "test", "rows": len(real_test)},
        "features": list(FEATURE_COLUMNS),
        "macro_f1": f1_score(real_test["label"], predictions, labels=LABELS, average="macro", zero_division=0),
        "per_class": {label: report[label] for label in LABELS},
    }
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics
