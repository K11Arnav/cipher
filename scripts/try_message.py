"""Ad-hoc CLI script to test the trained ensemble on a single message."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.ensemble import load_ensemble

if __name__ == "__main__":
    message = sys.argv[1] if len(sys.argv) > 1 else input("Enter message: ")

    ensemble = load_ensemble(
        lgb_model_path=ROOT / "models/lightgbm.joblib",
        ft_model_path=ROOT / "models/fasttext.bin",
        meta_model_path=ROOT / "models/meta_learner.joblib",
    )

    result = ensemble.predict_single(message)
    print(json.dumps(result, indent=2))
