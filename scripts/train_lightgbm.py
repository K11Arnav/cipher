"""Train and evaluate the Milestone 4 LightGBM model."""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.lightgbm_model import train_and_evaluate


if __name__ == "__main__":
    metrics = train_and_evaluate(
        ROOT / "data/features", ROOT / "models/lightgbm.joblib", ROOT / "results/lightgbm_metrics.json"
    )
    print(f"real-only macro F1: {metrics['macro_f1']:.6f}")
