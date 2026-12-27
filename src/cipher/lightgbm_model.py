"""Milestone 4 LightGBM model on engineered SMS features."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import lightgbm as lgb
import pandas as pd
from sklearn.metrics import classification_report, f1_score


LABELS = ("legit", "spam", "scam")
NUMERIC_FEATURES = (
    "has_url", "url_is_shortened", "num_urls", "urgency_score", "has_otp_request",
    "has_currency_amount", "message_length", "special_char_ratio",
)
CATEGORICAL_FEATURE = "sender_id_pattern"
FEATURE_COLUMNS = (*NUMERIC_FEATURES, CATEGORICAL_FEATURE)
SENDER_CATEGORIES = ("alphanumeric_dlt", "numeric", "unknown")


def load_splits(feature_path: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Load locked train data plus real-only validation and test slices."""
    data = pd.read_parquet(feature_path)
    train = data.loc[data["split"] == "train"].copy()
    real_val = data.loc[(data["source"] == "real") & (data["split"] == "val")].copy()
    real_test = data.loc[(data["source"] == "real") & (data["split"] == "test")].copy()
    for frame in (train, real_val, real_test):
        frame[CATEGORICAL_FEATURE] = pd.Categorical(frame[CATEGORICAL_FEATURE], categories=SENDER_CATEGORIES)
    return train, real_val, real_test


def lightgbm_model() -> lgb.LGBMClassifier:
    """Create the approved multiclass, imbalance-aware LightGBM classifier."""
    return lgb.LGBMClassifier(
        objective="multiclass", num_class=3, n_estimators=300, learning_rate=0.05,
        num_leaves=31, random_state=42, class_weight="balanced",
    )


def train_and_evaluate(feature_path: Path, model_path: Path, metrics_path: Path) -> dict[str, object]:
    """Fit LightGBM, early-stop on real validation, and report real-only test metrics."""
    train, real_val, real_test = load_splits(feature_path)
    model = lightgbm_model()
    model.fit(
        train.loc[:, FEATURE_COLUMNS], train["label"], categorical_feature=[CATEGORICAL_FEATURE],
        eval_set=[(real_val.loc[:, FEATURE_COLUMNS], real_val["label"])], eval_metric="multi_logloss",
        callbacks=[lgb.early_stopping(stopping_rounds=30, verbose=False)],
    )
    predictions = model.predict(real_test.loc[:, FEATURE_COLUMNS])
    report = classification_report(real_test["label"], predictions, labels=LABELS, output_dict=True, zero_division=0)
    metrics: dict[str, object] = {
        "evaluation_slice": {"source": "real", "split": "test", "rows": len(real_test)},
        "validation_slice": {"source": "real", "split": "val", "rows": len(real_val)},
        "features": list(FEATURE_COLUMNS), "best_iteration": model.best_iteration_,
        "macro_f1": f1_score(real_test["label"], predictions, labels=LABELS, average="macro", zero_division=0),
        "per_class": {label: report[label] for label in LABELS},
    }
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics
