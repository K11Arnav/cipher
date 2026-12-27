"""Train and evaluate the Milestone 5 FastText model."""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.fasttext_model import train_and_evaluate


if __name__ == "__main__":
    metrics = train_and_evaluate(
        ROOT / "data/features", ROOT / "data/fasttext/train.txt", ROOT / "data/fasttext/validation.txt",
        ROOT / "models/fasttext.bin", ROOT / "results/fasttext_metrics.json",
    )
    print(f"real-only macro F1: {metrics['macro_f1']:.6f}")
