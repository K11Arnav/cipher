"""Milestone 9 Streamlit Analytics Dashboard for Cipher."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
FEATURES_PATH = ROOT / "data/features"
RESULTS_DIR = ROOT / "results"
MODELS_DIR = ROOT / "models"


def load_latency_percentiles() -> dict[str, float | None]:
    """Load p50/p95/p99 from results/latency_percentiles.json (None if missing)."""
    out: dict[str, float | None] = {"p50": None, "p95": None, "p99": None}
    try:
        data = json.loads((RESULTS_DIR / "latency_percentiles.json").read_text(encoding="utf-8"))
        for k in out:
            out[k] = float(data[k])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return out


def _fmt_latency(value: float | None) -> str:
    return f"{value:.2f} ms actual" if value is not None else "n/a"


@st.cache_data
def load_feature_data() -> pd.DataFrame | None:
    if FEATURES_PATH.exists():
        return pd.read_parquet(FEATURES_PATH)
    return None


@st.cache_data
def load_metrics_files() -> dict[str, dict]:
    metrics = {}
    for key in ("baseline", "lightgbm", "fasttext", "ensemble"):
        p = RESULTS_DIR / f"{key}_metrics.json"
        if p.exists():
            metrics[key] = json.loads(p.read_text(encoding="utf-8"))
    return metrics


@st.cache_data
def get_lgb_feature_importance() -> pd.DataFrame | None:
    lgb_path = MODELS_DIR / "lightgbm.joblib"
    if lgb_path.exists():
        model = joblib.load(lgb_path)
        features = getattr(model, "feature_name_", [
            "has_url", "url_is_shortened", "num_urls", "urgency_score",
            "has_otp_request", "has_currency_amount", "message_length",
            "special_char_ratio", "sender_id_pattern"
        ])
        importances = model.feature_importances_
        df = pd.DataFrame({"Feature": features, "Importance": importances})
        return df.sort_values(by="Importance", ascending=False)
    return None


def main() -> None:
    st.set_page_config(
        page_title="Cipher Analytics & Performance",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("🛡️ Cipher: SMS Scam & Spam Detection Pipeline")
    st.markdown(
        "Production-grade distributed NLP & ensemble classification system for SMS fraud detection."
    )

    metrics_map = load_metrics_files()
    df_features = load_feature_data()

    # Metrics Summary Row
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric(
            label="Baseline Macro F1",
            value=f"{metrics_map.get('baseline', {}).get('macro_f1', 0.0):.4f}",
        )
    with m2:
        st.metric(
            label="LightGBM Macro F1",
            value=f"{metrics_map.get('lightgbm', {}).get('macro_f1', 0.0):.4f}",
        )
    with m3:
        st.metric(
            label="FastText Macro F1",
            value=f"{metrics_map.get('fasttext', {}).get('macro_f1', 0.0):.4f}",
        )
    with m4:
        ensemble_f1 = metrics_map.get("ensemble", {}).get("macro_f1", 0.0)
        baseline_f1 = metrics_map.get("baseline", {}).get("macro_f1", 0.0)
        delta_f1 = ensemble_f1 - baseline_f1
        st.metric(
            label="Ensemble Macro F1",
            value=f"{ensemble_f1:.4f}",
            delta=f"+{delta_f1:.4f} vs Baseline",
        )

    st.divider()

    # Panel 1: Class Distribution
    st.header("1. Class Distribution (Real vs Synthetic)")
    if df_features is not None:
        c1, c2 = st.columns(2)
        with c1:
            st.subheader("Dataset Counts by Source & Class")
            dist_df = (
                df_features.groupby(["source", "label"])
                .size()
                .unstack(fill_value=0)
                .reset_index()
            )
            st.dataframe(dist_df, use_container_width=True)

        with c2:
            st.subheader("Class Breakdown (%)")
            total_counts = df_features["label"].value_counts(normalize=True) * 100
            st.bar_chart(total_counts)
    else:
        st.info("Feature dataset Parquet not found at data/features")

    st.divider()

    # Panel 2: Top Risk Signals & Feature Importance
    st.header("2. Top Risk Signals (LightGBM Feature Importance)")
    imp_df = get_lgb_feature_importance()
    if imp_df is not None:
        c1, c2 = st.columns([2, 1])
        with c1:
            st.bar_chart(imp_df.set_index("Feature"))
        with c2:
            st.markdown("### Signal Key")
            st.markdown("""
            - **`urgency_score`**: Count of high-risk urgency terms (`blocked`, `verify`, `immediately`).
            - **`url_is_shortened`**: Presence of shortened link domains (`bit.ly`, `tinyurl`).
            - **`has_otp_request`**: Regex match for OTP/PIN/CVV solicitation.
            - **`has_currency_amount`**: Dollar/Rupee amount pattern.
            - **`sender_id_pattern`**: Header structure (`alphanumeric_dlt`, `numeric`, `unknown`).
            """)
    else:
        st.info("LightGBM model not found.")

    st.divider()

    # Panel 3: Model Performance (Real-Only Holdout Set)
    st.header("3. Model Performance Comparison (Real-Only Holdout Set)")
    rows = []
    for model_name, mdict in metrics_map.items():
        per_class = mdict.get("per_class", {})
        rows.append({
            "Model": model_name.capitalize(),
            "Macro F1": mdict.get("macro_f1", 0.0),
            "Legit F1": per_class.get("legit", {}).get("f1-score", 0.0),
            "Spam F1": per_class.get("spam", {}).get("f1-score", 0.0),
            "Scam F1": per_class.get("scam", {}).get("f1-score", 0.0),
        })
    if rows:
        st.dataframe(pd.DataFrame(rows).set_index("Model"), use_container_width=True)

    st.divider()

    # Panel 4: Confusion Matrix
    st.header("4. Ensemble Confusion Matrix (Real-Only Holdout)")
    ens_metrics = metrics_map.get("ensemble", {})
    if ens_metrics:
        # Show real holdout summary
        real_rows = ens_metrics.get("evaluation_slice", {}).get("rows", 1179)
        st.write(f"Evaluated on {real_rows} real holdout SMS test messages.")
        per_class_df = pd.DataFrame(ens_metrics.get("per_class", {})).T
        st.dataframe(per_class_df, use_container_width=True)

    st.divider()

    # Panel 5: Latency Distribution
    st.header("5. Real-Time Inference Latency Specs")
    lat = load_latency_percentiles()
    col_l1, col_l2, col_l3 = st.columns(3)
    with col_l1:
        st.metric("p50 Latency Target", "< 3.0 ms", delta=_fmt_latency(lat["p50"]))
    with col_l2:
        st.metric("p95 Latency Target", "< 6.0 ms", delta=_fmt_latency(lat["p95"]))
    with col_l3:
        st.metric("p99 Latency Budget", "< 10.0 ms", delta=_fmt_latency(lat["p99"]))


if __name__ == "__main__":
    main()
