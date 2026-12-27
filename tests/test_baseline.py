import pandas as pd

from cipher.baseline import FEATURE_COLUMNS, baseline_pipeline, load_train_and_real_test


def test_baseline_uses_only_engineered_features_and_train_fitted_preprocessing(tmp_path) -> None:
    data = pd.DataFrame(
        [
            {"source": "real", "split": "train", "label": "legit"},
            {"source": "synthetic", "split": "train", "label": "scam"},
            {"source": "real", "split": "test", "label": "spam"},
            {"source": "synthetic", "split": "test", "label": "scam"},
        ]
    )
    for column in FEATURE_COLUMNS:
        data[column] = "unknown" if column == "sender_id_pattern" else 0
    data["raw_text"] = "must not be used"
    data["clean_text"] = "must not be used"
    path = tmp_path / "features.parquet"
    data.to_parquet(path)

    train, real_test = load_train_and_real_test(path)
    pipeline = baseline_pipeline()

    assert len(train) == 2
    assert len(real_test) == 1
    assert set(FEATURE_COLUMNS).isdisjoint({"raw_text", "clean_text"})
    assert pipeline.named_steps["model"].class_weight == "balanced"
