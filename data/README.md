# Data sources and augmentation

`raw/uci/SMSSpamCollection` is the UCI SMS Spam Collection (Almeida and Hidalgo, 2011), downloaded from <https://archive.ics.uci.edu/dataset/228/sms+spam+collection>. It contains 5,574 English ham/spam SMS records.

`raw/kaggle/spam_ham_india.csv` is Kaggle dataset `junioralive/india-spam-sms-classification`, **India Spam SMS Classification**, downloaded on 2026-09-18 from <https://www.kaggle.com/datasets/junioralive/india-spam-sms-classification>. It contains 2,267 Indian telecom SMS records with `Msg` and binary `Label` columns.

`processed/combined_labeled.csv` is generated locally and is not a replacement for either source. It has `message_id`, `raw_text`, `label`, `source`, and pre-assigned `split` columns. Original rows are written first with `source=real`; generated rows have `source=synthetic`.

Run `uv run python scripts/build_dataset.py` to create the 500,000-row dataset. Its exact class counts are 350,000 `legit`, 100,000 `spam`, and 50,000 `scam`. Before augmentation, real rows are deterministically stratified 70/15/15 into `train`/`val`/`test`. Only real `train` rows are template inputs; all generated rows are `source=synthetic, split=train`. The generator varies URLs, financial amounts, bank names, sender IDs, reference/offer codes, plus sampled character obfuscation and emoji. It never edits a real row or mines its validation/test text.

The processed CSV is deliberately a Milestone 1 artifact. The Spark job in Milestone 2 must preserve the pre-assigned `source` and `split` values and emit the partitioned Parquet feature store required by the PRD; it must not shuffle or re-split rows.
