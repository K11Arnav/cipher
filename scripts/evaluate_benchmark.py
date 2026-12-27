"""Compare the trained ensemble and hybrid engine on the SMS benchmark."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import classification_report

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cipher.engine import VERDICTS, ScamShieldEngine
from cipher.ensemble import LABELS, load_ensemble
from cipher.storage import ScamShieldStore


def summarize(cases: list[dict[str, Any]], scores: list[dict[str, Any]]) -> dict[str, Any]:
    expected = [case["expected_label"] for case in cases]
    predictions = [score["prediction"] for score in scores]
    report = classification_report(
        expected, predictions, labels=LABELS, output_dict=True, zero_division=0,
    )

    def subcategory_accuracy(subcategory: str) -> float:
        matches = [
            case["expected_label"] == predicted
            for case, predicted in zip(cases, predictions)
            if case["subcategory"] == subcategory
        ]
        return sum(matches) / len(matches)

    latency = [score["latency_ms"] for score in scores]
    return {
        "macro_f1": report["macro avg"]["f1-score"],
        "accuracy": report["accuracy"],
        "per_class": {
            label: {
                "precision": report[label]["precision"],
                "recall": report[label]["recall"],
                "f1": report[label]["f1-score"],
                "support": int(report[label]["support"]),
            }
            for label in LABELS
        },
        "legit_otp_fp_rate": round(1 - subcategory_accuracy("legit_bank_otp"), 4),
        "legit_transactional_fp_rate": round(1 - subcategory_accuracy("legit_transactional_alert"), 4),
        "scam_recall": report["scam"]["recall"],
        "adversarial_evasion_recall": subcategory_accuracy("adversarial_evasion_scam"),
        "latency_ms": {
            "avg": float(np.mean(latency)),
            **{f"p{p}": float(np.percentile(latency, p)) for p in (50, 95, 99)},
        },
    }


def main() -> None:
    benchmark = json.loads((ROOT / "data/benchmark/real_world_benchmark.json").read_text(encoding="utf-8"))
    cases = benchmark["cases"]
    ensemble = load_ensemble(
        ROOT / "models/lightgbm.joblib",
        ROOT / "models/fasttext.bin",
        ROOT / "models/meta_learner.joblib",
    )
    engine = ScamShieldEngine(ensemble, ScamShieldStore(":memory:"))
    raw_scores = []
    hybrid_scores = []
    groups: dict[tuple[str, str], list[int]] = {}
    for index, case in enumerate(cases):
        message = case["message"]
        raw_scores.append(ensemble.predict_single(message))
        hybrid_scores.append(engine.score(message, sender_id=case.get("sender_id"), record_audit=False))
        groups.setdefault((case["subcategory"], case["expected_label"]), []).append(index)

    def accuracy(indices: list[int], scores: list[dict[str, Any]]) -> float:
        return sum(scores[i]["prediction"] == cases[i]["expected_label"] for i in indices) / len(indices)

    report = {
        "benchmark_version": benchmark["version"],
        "total_cases": len(cases),
        "raw_ml": summarize(cases, raw_scores),
        "hybrid_engine": {
            **summarize(cases, hybrid_scores),
            "verdict_distribution": {
                verdict: sum(score["verdict"] == verdict for score in hybrid_scores)
                for verdict in VERDICTS
            },
        },
        "by_subcategory": [
            {
                "subcategory": subcategory,
                "expected_label": label,
                "count": len(indices),
                "raw_ml_accuracy": accuracy(indices, raw_scores),
                "hybrid_accuracy": accuracy(indices, hybrid_scores),
            }
            for (subcategory, label), indices in groups.items()
        ],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    output = ROOT / "results/benchmark_metrics.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(report, indent=2)
    output.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)


if __name__ == "__main__":
    main()
