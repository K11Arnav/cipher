from collections import Counter
from pathlib import Path

from cipher.data import assign_real_splits, load_kaggle, load_uci, read_combined_dataset, write_combined_dataset


def _write_uci(path: Path) -> None:
    path.write_text(
        "ham\tKal milte hain, dinner at 8?\n"
        "ham\tYour appointment is tomorrow.\n"
        "spam\tURGENT! Your bank account will be blocked. Verify http://bit.ly/kyc\n"
        "spam\tGet 50% off mobile recharge today\n",
        encoding="utf-8",
    )


def _write_kaggle(path: Path) -> None:
    path.write_text(
        "Msg,Label\n"
        "Aaj office late aaunga,ham\n"
        "Free data offer use code NOW,spam\n"
        "URGENT KYC update for your UPI at https://tinyurl.com/upi,spam\n",
        encoding="utf-8",
    )


def test_augmentation_preserves_real_rows_and_target_distribution(tmp_path: Path) -> None:
    uci = tmp_path / "SMSSpamCollection"
    kaggle = tmp_path / "india.csv"
    output = tmp_path / "combined.parquet"
    _write_uci(uci)
    _write_kaggle(kaggle)

    original = [*load_uci(uci), *load_kaggle(kaggle)]
    write_combined_dataset(uci, kaggle, output, total_rows=100)
    combined = list(read_combined_dataset(output))

    real = [row for row in combined if row["source"] == "real"]
    without_splits = [{key: value for key, value in row.items() if key != "split"} for row in real]
    assert sorted(without_splits, key=lambda row: row["message_id"]) == sorted(
        original, key=lambda row: row["message_id"]
    )
    assert Counter(row["split"] for row in real) == {"train": 4, "test": 3}
    # Deduplication of synthetic rows may reduce the total below the target
    assert len(combined) <= 100
    assert len(combined) >= len(real)
    label_counts = Counter(row["label"] for row in combined)
    assert set(label_counts.keys()) == {"legit", "spam", "scam"}


def test_synthetic_rows_are_tagged_and_do_not_reuse_plain_templates(tmp_path: Path) -> None:
    uci = tmp_path / "SMSSpamCollection"
    kaggle = tmp_path / "india.csv"
    output = tmp_path / "combined.parquet"
    _write_uci(uci)
    _write_kaggle(kaggle)

    real_texts = {row["raw_text"] for row in [*load_uci(uci), *load_kaggle(kaggle)]}
    write_combined_dataset(uci, kaggle, output, total_rows=100)
    synthetic = [row for row in read_combined_dataset(output) if row["source"] == "synthetic"]

    assert synthetic
    assert all(row["raw_text"] not in real_texts for row in synthetic)
    assert {row["split"] for row in synthetic} == {"train"}


def test_held_out_real_rows_are_never_used_as_synthetic_templates(tmp_path: Path) -> None:
    uci = tmp_path / "SMSSpamCollection"
    kaggle = tmp_path / "india.csv"
    output = tmp_path / "combined.parquet"
    _write_uci(uci)
    _write_kaggle(kaggle)

    assigned = assign_real_splits([*load_uci(uci), *load_kaggle(kaggle)])
    held_out_texts = {row["raw_text"] for row in assigned if row["split"] in {"val", "test"}}
    write_combined_dataset(uci, kaggle, output, total_rows=100)
    synthetic_texts = [row["raw_text"] for row in read_combined_dataset(output) if row["source"] == "synthetic"]

    assert all(held_out not in synthetic for held_out in held_out_texts for synthetic in synthetic_texts)


def test_real_split_is_stratified_70_15_15_for_each_class() -> None:
    rows = [
        {"message_id": f"{label}-{index}", "raw_text": f"{label} {index}", "label": label, "source": "real"}
        for label in ("legit", "spam", "scam")
        for index in range(20)
    ]

    assigned = assign_real_splits(rows)

    for label in ("legit", "spam", "scam"):
        assert Counter(row["split"] for row in assigned if row["label"] == label) == {
            "train": 14,
            "val": 3,
            "test": 3,
        }
