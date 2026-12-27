"""Spark feature job for Cipher's pre-split combined SMS dataset."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from pyspark.sql import DataFrame, SparkSession
from pyspark.sql.functions import col, udf
from pyspark.sql.types import BooleanType, DoubleType, IntegerType, StringType

from cipher.features import (
    clean_text,
    has_currency_amount,
    has_otp_request,
    has_url,
    message_length,
    num_urls,
    sender_id_pattern,
    special_char_ratio,
    urgency_score,
    url_is_shortened,
)


def feature_dataframe(input_path: Path, spark: SparkSession) -> DataFrame:
    """Load pre-assigned data and add features without changing source or split."""
    raw = spark.read.parquet(str(input_path))
    return (
        raw.select("message_id", "raw_text", "label", "source", "split")
        .withColumn("clean_text", udf(clean_text, StringType())(col("raw_text")))
        .withColumn("has_url", udf(has_url, BooleanType())(col("raw_text")))
        .withColumn("url_is_shortened", udf(url_is_shortened, BooleanType())(col("raw_text")))
        .withColumn("num_urls", udf(num_urls, IntegerType())(col("raw_text")))
        .withColumn("urgency_score", udf(urgency_score, DoubleType())(col("raw_text")))
        .withColumn("has_otp_request", udf(has_otp_request, BooleanType())(col("raw_text")))
        .withColumn("has_currency_amount", udf(has_currency_amount, BooleanType())(col("raw_text")))
        .withColumn("sender_id_pattern", udf(sender_id_pattern, StringType())(col("raw_text")))
        .withColumn("message_length", udf(message_length, IntegerType())(col("raw_text")))
        .withColumn("special_char_ratio", udf(special_char_ratio, DoubleType())(col("raw_text")))
    )


def run_feature_job(input_path: Path, output_path: Path) -> None:
    """Write the PRD feature store, partitioned by the existing source and split."""
    source_root = str(Path(__file__).resolve().parents[1])
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    os.environ["PYTHONPATH"] = ":".join(filter(None, (source_root, existing_pythonpath)))
    os.environ["PYSPARK_PYTHON"] = sys.executable
    os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable
    spark = SparkSession.builder.master("local[*]").appName("cipher-feature-pipeline").getOrCreate()
    try:
        feature_dataframe(input_path, spark).write.mode("overwrite").partitionBy("source", "split").parquet(str(output_path))
    finally:
        spark.stop()
