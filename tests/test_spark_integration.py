import os
import sys
from pathlib import Path

import pandas as pd
from pyspark.sql import SparkSession

from cipher.spark_job import run_feature_job


EXPECTED_COLUMNS = {
    "message_id",
    "raw_text",
    "clean_text",
    "label",
    "source",
    "has_url",
    "url_is_shortened",
    "num_urls",
    "urgency_score",
    "has_otp_request",
    "has_currency_amount",
    "sender_id_pattern",
    "message_length",
    "special_char_ratio",
    "split",
}


def test_spark_feature_job_preserves_preassigned_provenance(tmp_path: Path) -> None:
    input_path = tmp_path / "fixture.parquet"
    rows = [
        {
            "message_id": str(index),
            "raw_text": (
                f'VK-HDFCBK: URGENT "verify" https://bit.ly/{index} OTP {index}\nSee terms'
                if index == 0
                else f"VK-HDFCBK: URGENT verify https://bit.ly/{index} OTP {index}"
            ),
            "label": "scam" if index % 3 == 0 else "spam" if index % 3 == 1 else "legit",
            "source": "real" if index < 30 else "synthetic",
            "split": "test" if index < 10 else "val" if index < 20 else "train",
        }
        for index in range(60)
    ]
    pd.DataFrame(rows).to_parquet(input_path, index=False)

    output_path = tmp_path / "features"
    os.environ["PYSPARK_PYTHON"] = sys.executable
    os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable
    run_feature_job(input_path, output_path)
    spark = SparkSession.builder.master("local[2]").appName("cipher-feature-test").getOrCreate()
    try:
        output = spark.read.parquet(str(output_path))
        assert set(output.columns) == EXPECTED_COLUMNS
        assert output.count() == 60
        assert output.filter("source = 'real' AND split = 'test'").count() == 10
        sample = output.filter("message_id = '0'").first()
        assert sample.sender_id_pattern == "alphanumeric_dlt"
        assert sample.has_url is True
    finally:
        spark.stop()
