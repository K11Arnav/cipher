"""Milestone 1: acquire, label, and augment the SMS corpus."""

from __future__ import annotations

import csv
import hashlib
import multiprocessing
import random
import re
import uuid
from collections import Counter
from pathlib import Path
from typing import Iterable, Iterator

import numpy as np
import pandas as pd

random.seed(42)
np.random.seed(42)


LABELS = ("legit", "spam", "scam")
TARGET_RATIOS = {"legit": 0.70, "spam": 0.20, "scam": 0.10}
URL_PATTERN = re.compile(r"(?:https?://|www\.|\b(?:bit\.ly|tinyurl\.com)/)\S+", re.IGNORECASE)
SCAM_URGENCY = ("urgent", "immediately", "hurry", "expire", "blocked", "suspend", "verify")
SCAM_FINANCIAL = (
    "bank",
    "account",
    "kyc",
    "upi",
    "wallet",
    "loan",
    "credit",
    "debit",
    "payment",
    "refund",
    "reward",
    "prize",
    "otp",
    "pin",
    "cvv",
)
MONEY_PATTERN = re.compile(r"(?:₹|rs\.?|inr)\s?\d[\d,]*", re.IGNORECASE)
OTP_PATTERN = re.compile(r"\b(?:otp|pin|cvv)\b", re.IGNORECASE)

SENDER_IDS = ("VK-HDFCBK", "AD-SBIBNK", "VM-ICICIB", "BP-AXISBK", "JP-PAYTM")
BANKS = ("SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "Kotak Bank")
SHORT_URLS = ("https://bit.ly/vfy", "https://tinyurl.com/secure", "https://rb.gy/kyc")
NORMAL_URLS = ("https://secure.example.in/verify", "https://account.example.in/update")
EMOJIS = ("⚠️", "🔔", "✅")


def stable_message_id(text: str, source_name: str, row_number: int) -> str:
    """Create a deterministic UUID for a source record or synthetic variant."""
    value = f"{source_name}:{row_number}:{text}"
    return str(uuid.UUID(bytes=hashlib.sha256(value.encode("utf-8")).digest()[:16]))


def map_binary_label(raw_label: str, text: str) -> str:
    """Map a binary source label to Cipher's three documented classes."""
    if raw_label.strip().lower() in {"ham", "legit", "not spam"}:
        return "legit"

    lowered = text.lower()
    has_url = bool(URL_PATTERN.search(text))
    has_urgency = any(term in lowered for term in SCAM_URGENCY)
    has_financial_signal = any(term in lowered for term in SCAM_FINANCIAL)
    return "scam" if has_url and has_urgency and has_financial_signal else "spam"


def load_uci(path: Path) -> list[dict[str, str]]:
    """Read UCI's tab-delimited SMS Spam Collection without changing message text."""
    rows: list[dict[str, str]] = []
    with path.open(encoding="utf-8", newline="") as handle:
        for row_number, line in enumerate(handle):
            raw_label, text = line.rstrip("\n").split("\t", maxsplit=1)
            rows.append(
                {
                    "message_id": stable_message_id(text, "uci", row_number),
                    "raw_text": text,
                    "label": map_binary_label(raw_label, text),
                    "source": "real",
                }
            )
    return rows


def load_kaggle(path: Path) -> list[dict[str, str]]:
    """Read the selected Kaggle Indian SMS dataset without changing message text."""
    rows: list[dict[str, str]] = []
    with path.open(encoding="utf-8", newline="") as handle:
        for row_number, row in enumerate(csv.DictReader(handle)):
            text = row.get("Msg") or ""
            if not text.strip():
                continue
            raw_label = row.get("Label") or ""
            rows.append(
                {
                    "message_id": stable_message_id(text, "kaggle", row_number),
                    "raw_text": text,
                    "label": map_binary_label(raw_label, text),
                    "source": "real",
                }
            )
    return rows


def target_counts(total_rows: int) -> dict[str, int]:
    """Return exact class counts for the PRD's 70/20/10 distribution."""
    counts = {label: int(total_rows * ratio) for label, ratio in TARGET_RATIOS.items()}
    counts["legit"] += total_rows - sum(counts.values())
    return counts


def assign_real_splits(real_rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """Deterministically stratify real rows before any augmentation is performed."""
    assigned: list[dict[str, str]] = []
    for label in LABELS:
        rows = sorted(
            (row for row in real_rows if row["label"] == label),
            key=lambda row: row["message_id"],
        )
        train_end = int(len(rows) * 0.70)
        val_end = train_end + int(len(rows) * 0.15)
        for index, row in enumerate(rows):
            split = "train" if index < train_end else "val" if index < val_end else "test"
            assigned.append({**row, "split": split})
    return assigned


def _replace_entities(text: str, label: str, variant: int) -> str:
    """Render a distinct template variation from a real message pattern."""
    bank = BANKS[variant % len(BANKS)]
    sender = SENDER_IDS[variant % len(SENDER_IDS)]
    url = (SHORT_URLS if label == "scam" else NORMAL_URLS)[variant % (len(SHORT_URLS) if label == "scam" else len(NORMAL_URLS))]
    rendered = URL_PATTERN.sub(url, text)
    rendered = MONEY_PATTERN.sub(f"₹{500 + (variant % 95) * 250}", rendered)
    rendered = re.sub(r"\b(?:sbi|hdfc|icici|axis|kotak)(?:\s+bank)?\b", bank, rendered, flags=re.IGNORECASE)

    if label == "scam":
        if not URL_PATTERN.search(rendered):
            rendered = f"{rendered} Verify at {url}."
        if not OTP_PATTERN.search(rendered):
            rendered = f"{rendered} Never share OTP {100000 + variant % 900000}."
        rendered = f"{sender}: {rendered} Ref {100000 + variant % 900000}."
    elif label == "spam":
        rendered = f"{sender}: {rendered} Offer code {1000 + variant % 9000}."
    else:
        rendered = f"{rendered} - sent from {sender}"

    if variant % 10 == 0:
        rendered = rendered.replace("o", "0", 1)
    if variant % 17 == 0:
        rendered = f"{EMOJIS[variant % len(EMOJIS)]} {rendered}"
    return rendered


def _generate_one(args: tuple[str, str, int, list[dict[str, str]]]) -> dict[str, str]:
    """Generate a single synthetic row (picklable top-level function for multiprocessing).

    REPRODUCIBILITY NOTE: this function and _replace_entities are purely
    deterministic on their inputs — all variation derives from arithmetic on
    the *variant* integer, not from the random/np.random modules.  This means
    multiprocessing.Pool does not introduce RNG-state divergence across workers.
    If you ever add random.choice() / np.random calls here, you MUST switch to
    per-task ``random.Random(42 + variant)`` instances instead of the global RNG.
    """
    label, raw_text, variant, _unused = args
    text = _replace_entities(raw_text, label, variant)
    return {
        "message_id": stable_message_id(text, f"synthetic-{label}", variant),
        "raw_text": text,
        "label": label,
        "source": "synthetic",
        "split": "train",
    }


def synthetic_rows(train_rows: list[dict[str, str]], required: dict[str, int]) -> list[dict[str, str]]:
    """Generate train-only records from real training patterns, never holdout rows.

    Uses multiprocessing for parallel generation, deduplicates on raw_text,
    and caps per-template usage to avoid feature-distribution skew.

    DEDUP POLICY: this is a single generate-then-filter pass with no backfill.
    If the template pool is small relative to ``required``, the final count may
    land below the target after dedup.  This is the intended behaviour — the
    alternative (a retry loop) risks infinite loops when the template pool is
    genuinely exhausted.  Callers that need a guaranteed floor should increase
    the template pool, not add a retry loop here.
    """
    by_label = {label: [row for row in train_rows if row["label"] == label] for label in LABELS}
    for label in LABELS:
        if required[label] and not by_label[label]:
            raise ValueError(f"cannot generate {label} rows without a real template")

    # Cap per-template usage: distribute evenly across available templates
    # so no single template dominates the synthetic distribution.
    args_list: list[tuple[str, str, int, list]] = []
    for label in LABELS:
        templates = by_label[label]
        n_templates = len(templates)
        max_per_template = -(-required[label] // n_templates)  # ceil division
        template_usage: Counter[int] = Counter()
        for variant in range(required[label]):
            t_idx = variant % n_templates
            if template_usage[t_idx] < max_per_template:
                template_usage[t_idx] += 1
                args_list.append((label, templates[t_idx]["raw_text"], variant, []))

    # Parallel generation
    n_workers = min(multiprocessing.cpu_count(), 8)
    with multiprocessing.Pool(n_workers) as pool:
        rows = pool.map(_generate_one, args_list, chunksize=1024)

    # Deduplicate on raw_text hash
    seen: set[str] = set()
    deduped: list[dict[str, str]] = []
    for row in rows:
        h = hashlib.sha256(row["raw_text"].encode("utf-8")).hexdigest()
        if h not in seen:
            seen.add(h)
            deduped.append(row)
    return deduped


def write_combined_dataset(uci_path: Path, kaggle_path: Path, output_path: Path, total_rows: int = 500_000) -> Counter[str]:
    """Create the PRD-scale corpus after locking stratified real holdouts.

    Writes output as Parquet for efficient downstream consumption.
    """
    real_rows = [*load_uci(uci_path), *load_kaggle(kaggle_path)]
    if len(real_rows) > total_rows:
        raise ValueError("target total must be at least the real dataset size")

    desired = target_counts(total_rows)
    real_counts = Counter(row["label"] for row in real_rows)
    if any(real_counts[label] > desired[label] for label in LABELS):
        raise ValueError("real labels exceed the requested target class distribution")
    required = {label: desired[label] - real_counts[label] for label in LABELS}
    assigned_real_rows = assign_real_splits(real_rows)
    train_rows = [row for row in assigned_real_rows if row["split"] == "train"]

    all_rows = assigned_real_rows + synthetic_rows(train_rows, required)
    df = pd.DataFrame(all_rows, columns=["message_id", "raw_text", "label", "source", "split"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(output_path, index=False)
    return Counter({label: desired[label] for label in LABELS})


def read_combined_dataset(path: Path) -> Iterable[dict[str, str]]:
    """Stream combined rows for integrity checks and later pipeline stages."""
    df = pd.read_parquet(path)
    yield from df.to_dict(orient="records")
