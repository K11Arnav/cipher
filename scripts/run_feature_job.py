"""Run the Milestone 2 Spark feature job."""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.spark_job import run_feature_job


if __name__ == "__main__":
    run_feature_job(ROOT / "data/processed/combined_labeled.parquet", ROOT / "data/features")
