# Training Cipher

Run the commands from the repository root with Python 3.11 and uv. The SMS feature job and Spark tests also need Java 17. Training writes local files under `models/` and updates metrics in `results/`.

## SMS

Download and extract both datasets to the paths below.

| Source | Local file |
| --- | --- |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | `data/raw/uci/SMSSpamCollection` |
| [India Spam SMS Classification](https://www.kaggle.com/datasets/junioralive/india-spam-sms-classification) | `data/raw/kaggle/spam_ham_india.csv` |

```sh
uv sync --frozen
uv run python scripts/build_dataset.py
uv run python scripts/run_feature_job.py
uv run python scripts/train_lightgbm.py
uv run python scripts/train_fasttext.py
uv run python scripts/train_ensemble.py
```

Both sources label messages as ham or spam. Cipher [derives scam labels](labeling_notes.md) and splits real messages before generating additional training examples. The dataset builder writes `data/processed/combined_labeled.parquet`. Spark preserves the splits in `data/features/`. FastText regenerates its text files in `data/fasttext/` on each training run.

The API loads LightGBM and FastText predictions into a logistic regression model. Sender, message and link checks also contribute to the final decision. Run `uv run python scripts/evaluate_benchmark.py` to refresh the [curated SMS benchmark](benchmark/real_world_benchmark.json).

## Email and URL classifiers

After training the SMS models, prepare these inputs for `uv run python scripts/train_email_url.py`.

- Extract the [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) into separate folders under `data/external/spamassassin/`. Use the `easy_ham`, `hard_ham`, `spam` and `spam_2` folders. The loader assigns labels using folder names.
- Extract the [PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) CSV into `data/external/phi/`.
- The script downloads the [Tranco list](https://tranco-list.eu/) if `data/external/tranco.zip` is missing. Reuse the same archive to keep the domain sample consistent.

Email scoring uses TF-IDF and logistic regression. URL scoring uses LightGBM on address features. The script holds out 20% of rows for evaluation. Variants of the same domain can occur in both splits, so the URL results do not measure performance on entirely new domains.

Restart the API after replacing models. Without these two classifiers, email scoring returns HTTP 503 and URL checks still report rule-based findings.
