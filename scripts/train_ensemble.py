"""Train and evaluate the Milestone 6 Stacked Meta-Learner Ensemble."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.ensemble import train_and_evaluate_ensemble


if __name__ == "__main__":
    metrics = train_and_evaluate_ensemble(
        feature_path=ROOT / "data/features",
        lgb_model_path=ROOT / "models/lightgbm.joblib",
        ft_model_path=ROOT / "models/fasttext.bin",
        meta_model_path=ROOT / "models/meta_learner.joblib",
        metrics_path=ROOT / "results/ensemble_metrics.json",
        n_splits=5,
    )
    print(f"Real-only holdout Ensemble Macro F1: {metrics['macro_f1']:.6f}")
