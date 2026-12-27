import pandas as pd

from cipher.lightgbm_model import CATEGORICAL_FEATURE, SENDER_CATEGORIES, load_splits


def test_lightgbm_uses_real_only_validation_and_test_with_native_category(tmp_path) -> None:
    data = pd.DataFrame(
        [
            {"source": "real", "split": "train", "sender_id_pattern": "unknown"},
            {"source": "synthetic", "split": "train", "sender_id_pattern": "numeric"},
            {"source": "real", "split": "val", "sender_id_pattern": "alphanumeric_dlt"},
            {"source": "synthetic", "split": "val", "sender_id_pattern": "numeric"},
            {"source": "real", "split": "test", "sender_id_pattern": "unknown"},
            {"source": "synthetic", "split": "test", "sender_id_pattern": "numeric"},
        ]
    )
    path = tmp_path / "features.parquet"
    data.to_parquet(path)

    train, real_val, real_test = load_splits(path)

    assert len(train) == 2
    assert len(real_val) == 1
    assert len(real_test) == 1
    assert tuple(real_val[CATEGORICAL_FEATURE].cat.categories) == SENDER_CATEGORIES
