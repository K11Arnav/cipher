"""Script to precompute and save dashboard metrics artifacts into static JSON files."""

from __future__ import annotations

from typing import Any

import json
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from cipher.ensemble import LABELS, load_ensemble
from cipher.lightgbm_model import FEATURE_COLUMNS

ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "data/features"
MODELS_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"


def generate_class_distribution() -> dict[str, dict[str, int]]:
    """Compute exact class distribution split by source (real vs synthetic)."""
    df = pd.read_parquet(DATA_PATH, columns=["source", "label"])
    grouped = df.groupby(["source", "label"]).size().unstack(fill_value=0)
    
    result = {
        "real": {label: int(grouped.loc["real", label]) if "real" in grouped.index and label in grouped.columns else 0 for label in LABELS},
        "synthetic": {label: int(grouped.loc["synthetic", label]) if "synthetic" in grouped.index and label in grouped.columns else 0 for label in LABELS},
    }
    return result


def generate_feature_importance() -> list[dict[str, float | str]]:
    """Extract LightGBM feature importances mapped to FEATURE_COLUMNS."""
    lgb_model = joblib.load(MODELS_DIR / "lightgbm.joblib")
    importances = lgb_model.feature_importances_
    
    items = []
    for feat, imp in zip(FEATURE_COLUMNS, importances):
        items.append({"feature": feat, "importance": float(imp)})
    
    # Sort descending by importance
    items.sort(key=lambda x: x["importance"], reverse=True)
    return items


def generate_confusion_matrix_and_latency() -> tuple[dict[str, Any], dict[str, float]]:
    """Compute ensemble confusion matrix on real test split and latency percentiles."""
    ensemble = load_ensemble(
        MODELS_DIR / "lightgbm.joblib",
        MODELS_DIR / "fasttext.bin",
        MODELS_DIR / "meta_learner.joblib",
    )
    
    df_data = pd.read_parquet(DATA_PATH)
    real_test = df_data.loc[(df_data["source"] == "real") & (df_data["split"] == "test")].reset_index(drop=True)
    
    # 1. Predictions for Confusion Matrix
    preds, _ = ensemble.predict_batch(real_test)
    cm = confusion_matrix(real_test["label"], preds, labels=list(LABELS))
    
    cm_dict = {
        "labels": list(LABELS),
        "matrix": cm.tolist(),
    }
    
    # 2. Latency percentiles measurement across representative test set messages
    sample_messages = real_test["raw_text"].sample(min(200, len(real_test)), random_state=42).tolist()
    
    # Warmup
    for msg in sample_messages[:10]:
        ensemble.predict_single(msg)
        
    latencies_ms = []
    for msg in sample_messages:
        res = ensemble.predict_single(msg)
        latencies_ms.append(res["latency_ms"])
        
    p50 = float(np.percentile(latencies_ms, 50))
    p95 = float(np.percentile(latencies_ms, 95))
    p99 = float(np.percentile(latencies_ms, 99))
    
    latency_dict = {
        "p50": round(p50, 2),
        "p95": round(p95, 2),
        "p99": round(p99, 2),
    }
    
    return cm_dict, latency_dict


def main() -> None:
    print("Generating class distribution...")
    class_dist = generate_class_distribution()
    (RESULTS_DIR / "class_distribution.json").write_text(json.dumps(class_dist, indent=2) + "\n", encoding="utf-8")
    
    print("Generating feature importance...")
    feat_imp = generate_feature_importance()
    (RESULTS_DIR / "feature_importance.json").write_text(json.dumps(feat_imp, indent=2) + "\n", encoding="utf-8")
    
    print("Generating ensemble confusion matrix and latency percentiles...")
    cm_data, latency_data = generate_confusion_matrix_and_latency()
    (RESULTS_DIR / "confusion_matrix.json").write_text(json.dumps(cm_data, indent=2) + "\n", encoding="utf-8")
    (RESULTS_DIR / "latency_percentiles.json").write_text(json.dumps(latency_data, indent=2) + "\n", encoding="utf-8")
    
    print("All static dashboard artifacts successfully generated in results/")


if __name__ == "__main__":
    main()
