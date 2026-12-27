"""Build Cipher's 500k-row combined labeled dataset."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.data import write_combined_dataset


if __name__ == "__main__":
    counts = write_combined_dataset(
        ROOT / "data/raw/uci/SMSSpamCollection",
        ROOT / "data/raw/kaggle/spam_ham_india.csv",
        ROOT / "data/processed/combined_labeled.parquet",
    )
    print(dict(counts))
