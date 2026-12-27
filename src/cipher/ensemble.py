"""Milestone 6 Stacked Meta-Learner Ensemble Model.

Stacks LightGBM (on engineered features) and FastText (on raw text)
using a LogisticRegression meta-learner calibrated on the real validation set.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import fasttext
import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score
from sklearn.preprocessing import StandardScaler

from cipher._fasttext_patch import patch_fasttext_predict
from cipher.features import (
    clean_text,
    has_currency_amount,
    has_otp_request,
    has_url,
    message_length,
    num_urls,
    sender_id_pattern,
    special_char_ratio,
    urgency_score,
    url_is_shortened,
)
from cipher.lightgbm_model import (
    NUMERIC_FEATURES,
    CATEGORICAL_FEATURE,
    FEATURE_COLUMNS,
    SENDER_CATEGORIES,
)

LABELS = ("legit", "spam", "scam")
LABEL_PREFIX = "__label__"
META_SIGNAL_FEATURES = ("urgency_score", "has_otp_request", "url_is_shortened")
SENDER_CATEGORY_CODES = {category: index for index, category in enumerate(SENDER_CATEGORIES)}


patch_fasttext_predict()


def extract_features_dict(raw_text: str) -> dict[str, Any]:
    """Extract raw signal features for a single text message."""
    return {
        "has_url": int(has_url(raw_text)),
        "url_is_shortened": int(url_is_shortened(raw_text)),
        "num_urls": num_urls(raw_text),
        "urgency_score": urgency_score(raw_text),
        "has_otp_request": int(has_otp_request(raw_text)),
        "has_currency_amount": int(has_currency_amount(raw_text)),
        "sender_id_pattern": sender_id_pattern(raw_text),
        "message_length": message_length(raw_text),
        "special_char_ratio": special_char_ratio(raw_text),
    }


def extract_features_df(df: pd.DataFrame) -> pd.DataFrame:
    """Prepare feature DataFrame for LightGBM with correct categorical dtypes."""
    res = df.loc[:, FEATURE_COLUMNS].copy()
    res[CATEGORICAL_FEATURE] = pd.Categorical(
        res[CATEGORICAL_FEATURE], categories=SENDER_CATEGORIES
    )
    return res


def get_lgb_probabilities(model: Any, df: pd.DataFrame, **predict_options: Any) -> np.ndarray:
    """Get LightGBM prediction probabilities aligned strictly with canonical LABELS ('legit', 'spam', 'scam')."""
    df_lgb = extract_features_df(df)
    raw_probs = model.predict_proba(df_lgb, **predict_options)
    return _align_probabilities(raw_probs, model.classes_)


def _align_probabilities(raw_probs: np.ndarray, model_classes: Any) -> np.ndarray:
    classes = list(model_classes)
    aligned_probs = np.zeros((len(raw_probs), len(LABELS)), dtype=np.float64)
    for c_idx, label in enumerate(LABELS):
        if label in classes:
            aligned_probs[:, c_idx] = raw_probs[:, classes.index(label)]
    return aligned_probs


def get_fasttext_probabilities(model: Any, texts: list[str] | pd.Series) -> np.ndarray:
    """Get FastText prediction probabilities aligned strictly with canonical LABELS ('legit', 'spam', 'scam')."""
    probs_matrix = np.zeros((len(texts), len(LABELS)), dtype=np.float64)
    for idx, text in enumerate(texts):
        cleaned = clean_text(str(text))
        labels, probs = model.predict(cleaned, k=len(LABELS))
        label_prob_map = {lbl.removeprefix(LABEL_PREFIX): p for lbl, p in zip(labels, probs)}
        for c_idx, label_name in enumerate(LABELS):
            probs_matrix[idx, c_idx] = label_prob_map.get(label_name, 0.0)
    return probs_matrix


def prepare_meta_features(
    lgb_probs: np.ndarray,
    ft_probs: np.ndarray,
    df: pd.DataFrame,
    scaler: StandardScaler | None = None,
    fit_scaler: bool = False,
) -> tuple[np.ndarray, StandardScaler]:
    """Combine base model probability predictions with scaled raw signal features.

    Base model probabilities are bounded 0-1 and NOT scaled. Only non-probability
    raw signal features (urgency_score, has_otp_request, url_is_shortened) are scaled via StandardScaler.
    """
    signals = df.loc[:, list(META_SIGNAL_FEATURES)].to_numpy(dtype=np.float64)
    if fit_scaler:
        scaler = StandardScaler()
        signals_scaled = scaler.fit_transform(signals)
    else:
        if scaler is None:
            scaler = StandardScaler()
            signals_scaled = scaler.fit_transform(signals)
        else:
            signals_scaled = scaler.transform(signals)

    X_meta = np.hstack([lgb_probs, ft_probs, signals_scaled])
    return X_meta, scaler


class EnsemblePredictor:
    """Inference wrapper for the stacked meta-learner ensemble.

    Uses full LightGBM and FastText models trained on the entire train split,
    along with the fitted LogisticRegression meta-learner and signal scaler.
    """

    def __init__(self, lgb_model: Any, ft_model: Any, meta_learner: Any, scaler: StandardScaler) -> None:
        self.lgb_model = lgb_model
        self.ft_model = ft_model
        self.meta_learner = meta_learner
        self.scaler = scaler
        self._single_row_booster = (
            lgb_model.booster_
            if isinstance(lgb_model, LGBMClassifier)
            and lgb_model.booster_.feature_name() == list(FEATURE_COLUMNS)
            and lgb_model.booster_.pandas_categorical == [list(SENDER_CATEGORIES)]
            else None
        )

    def predict_single(self, message: str) -> dict[str, Any]:
        """Real-time scoring with the legacy response shape."""
        start_time = time.perf_counter()
        components = self.predict_components(message)
        return {
            "prediction": components["prediction"],
            "probabilities": components["probabilities"],
            "top_signals": components["top_signals"],
            "latency_ms": round((time.perf_counter() - start_time) * 1000, 2),
        }

    def predict_components(self, message: str) -> dict[str, Any]:
        """Return model probabilities and features for one message."""
        if self._single_row_booster is None:
            return self.predict_components_batch([message])[0]

        features = extract_features_dict(message)
        # LightGBM uses these same categorical codes for the training DataFrame.
        sender_code = SENDER_CATEGORY_CODES.get(features[CATEGORICAL_FEATURE], np.nan)
        row = np.array([[*(features[name] for name in NUMERIC_FEATURES), sender_code]])
        raw_probs = self._single_row_booster.predict(row, num_threads=1)
        lgb_probs = _align_probabilities(raw_probs, self.lgb_model.classes_)
        ft_probs = get_fasttext_probabilities(self.ft_model, [message])
        signals = np.array([[features[name] for name in META_SIGNAL_FEATURES]], dtype=np.float64)
        meta_features = np.hstack([lgb_probs, ft_probs, self.scaler.transform(signals)])
        return self._component_results([features], lgb_probs, ft_probs, meta_features)[0]

    def predict_components_batch(self, messages: list[str]) -> list[dict[str, Any]]:
        """Score all rows with one LightGBM and one meta-learner prediction."""
        if not messages:
            return []

        features = [extract_features_dict(message) for message in messages]
        frame = pd.DataFrame(features)
        # A single thread avoids OpenMP startup costs for interactive inference.
        lgb_options = {"num_threads": 1} if isinstance(self.lgb_model, LGBMClassifier) else {}
        lgb_probs = get_lgb_probabilities(self.lgb_model, frame, **lgb_options)
        ft_probs = get_fasttext_probabilities(self.ft_model, messages)
        meta_features, _ = prepare_meta_features(lgb_probs, ft_probs, frame, scaler=self.scaler)
        return self._component_results(features, lgb_probs, ft_probs, meta_features)

    def _component_results(
        self,
        features: list[dict[str, Any]],
        lgb_probs: np.ndarray,
        ft_probs: np.ndarray,
        meta_features: np.ndarray,
    ) -> list[dict[str, Any]]:
        meta_probs = self.meta_learner.predict_proba(meta_features)
        meta_classes = list(self.meta_learner.classes_)
        meta_indices = [meta_classes.index(label) for label in LABELS]

        results = []
        for feats, lgb, ft, meta in zip(features, lgb_probs, ft_probs, meta_probs):
            probabilities = self._rounded_probabilities(meta[meta_indices])
            results.append({
                "prediction": max(probabilities, key=probabilities.__getitem__),
                "probabilities": probabilities,
                "lightgbm_probabilities": self._rounded_probabilities(lgb),
                "fasttext_probabilities": self._rounded_probabilities(ft),
                "features": feats,
                "top_signals": self._top_signals(feats),
            })
        return results

    @staticmethod
    def _rounded_probabilities(values: np.ndarray) -> dict[str, float]:
        return {label: round(float(value), 4) for label, value in zip(LABELS, values)}

    @staticmethod
    def _top_signals(features: dict[str, Any]) -> list[str]:
        # Lightweight heuristic top risk signals
        top_signals = []
        if features["urgency_score"] > 0:
            top_signals.append("urgency_score")
        if features["url_is_shortened"]:
            top_signals.append("url_is_shortened")
        if features["has_otp_request"]:
            top_signals.append("has_otp_request")
        if features["has_currency_amount"]:
            top_signals.append("has_currency_amount")
        if features["has_url"] and "url_is_shortened" not in top_signals:
            top_signals.append("has_url")

        return top_signals

    def predict_batch(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Batch prediction returning (predicted_labels, probabilities_matrix)."""
        lgb_probs = get_lgb_probabilities(self.lgb_model, df)
        ft_probs = get_fasttext_probabilities(self.ft_model, df["clean_text"])

        X_meta, _ = prepare_meta_features(
            lgb_probs, ft_probs, df, scaler=self.scaler, fit_scaler=False
        )
        meta_probs_raw = self.meta_learner.predict_proba(X_meta)
        meta_classes = list(self.meta_learner.classes_)

        meta_probs = np.zeros((len(df), len(LABELS)), dtype=np.float64)
        for c_idx, label in enumerate(LABELS):
            if label in meta_classes:
                meta_probs[:, c_idx] = meta_probs_raw[:, meta_classes.index(label)]

        pred_indices = np.argmax(meta_probs, axis=1)
        predictions = np.array([LABELS[i] for i in pred_indices])

        return predictions, meta_probs


def train_and_evaluate_ensemble(
    feature_path: Path,
    lgb_model_path: Path,
    ft_model_path: Path,
    meta_model_path: Path,
    metrics_path: Path,
    n_splits: int = 5,
) -> dict[str, Any]:
    """Train meta-learner using base model probability features and save meta-learner bundle."""
    data = pd.read_parquet(feature_path)
    real_val = data.loc[(data["source"] == "real") & (data["split"] == "val")].reset_index(drop=True)
    real_test = data.loc[(data["source"] == "real") & (data["split"] == "test")].reset_index(drop=True)

    # 1. Load full base models trained on complete train split
    lgb_full = joblib.load(lgb_model_path)
    ft_full = fasttext.load_model(str(ft_model_path))

    # 2. Extract base model prediction probabilities on real validation set
    lgb_val_p = get_lgb_probabilities(lgb_full, real_val)
    ft_val_p = get_fasttext_probabilities(ft_full, real_val["clean_text"])

    # 3. Fit Meta-Learner (Logistic Regression) with class_weight='balanced' on real validation set
    X_meta_val, scaler = prepare_meta_features(
        lgb_val_p, ft_val_p, real_val, fit_scaler=True
    )
    meta_learner = LogisticRegression(
        C=1.0, max_iter=1000, random_state=42, class_weight="balanced"
    )
    meta_learner.fit(X_meta_val, real_val["label"])

    ensemble = EnsemblePredictor(
        lgb_model=lgb_full,
        ft_model=ft_full,
        meta_learner=meta_learner,
        scaler=scaler,
    )

    # 4. Evaluate Ensemble on real-only holdout test set
    predictions, probs = ensemble.predict_batch(real_test)
    report = classification_report(
        real_test["label"], predictions, labels=LABELS, output_dict=True, zero_division=0
    )
    macro_f1 = f1_score(
        real_test["label"], predictions, labels=LABELS, average="macro", zero_division=0
    )

    metrics: dict[str, Any] = {
        "evaluation_slice": {"source": "real", "split": "test", "rows": len(real_test)},
        "validation_slice": {"source": "real", "split": "val", "rows": len(real_val)},
        "ensemble_type": "Stacked Meta-Learner (LogisticRegression on base probabilities + scaled signal features)",
        "meta_signal_features": list(META_SIGNAL_FEATURES),
        "macro_f1": float(macro_f1),
        "per_class": {label: report[label] for label in LABELS},
    }

    # Save meta-learner and scaler artifact bundle
    meta_model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"meta_learner": meta_learner, "scaler": scaler}, meta_model_path)

    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    return metrics


def load_ensemble(
    lgb_model_path: Path,
    ft_model_path: Path,
    meta_model_path: Path,
) -> EnsemblePredictor:
    """Factory function to load full base models and meta-learner into EnsemblePredictor."""
    lgb_model = joblib.load(lgb_model_path)
    ft_model = fasttext.load_model(str(ft_model_path))
    meta_bundle = joblib.load(meta_model_path)

    if isinstance(meta_bundle, dict):
        meta_learner = meta_bundle["meta_learner"]
        scaler = meta_bundle["scaler"]
    else:
        meta_learner = meta_bundle
        scaler = StandardScaler()

    return EnsemblePredictor(
        lgb_model=lgb_model,
        ft_model=ft_model,
        meta_learner=meta_learner,
        scaler=scaler,
    )
