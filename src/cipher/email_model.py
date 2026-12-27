"""Email-specific classifier: TF-IDF logistic regression on subject+body.

Trained on the Apache SpamAssassin public corpus (see
scripts/train_email_url.py). SMS threat-intel signals misfire on long
emails (38.7% legit false-positive rate measured 2026-12-27), so email
gets its own model instead of reusing the SMS ensemble.
"""

from __future__ import annotations

from pathlib import Path

import joblib


def email_text(subject: str | None, text: str) -> str:
    return f"{subject or ''}\n{text or ''}".strip()


class EmailModel:
    def __init__(self, pipeline):
        self.pipeline = pipeline

    def predict(self, subject: str | None, text: str) -> dict:
        probs = self.pipeline.predict_proba([email_text(subject, text)[:20000]])[0]
        classes = list(self.pipeline.classes_)
        spam_p = float(probs[classes.index("spam")]) if "spam" in classes else 0.0
        return {
            "prediction": "spam" if spam_p >= 0.5 else "legit",
            "probabilities": {c: float(p) for c, p in zip(classes, probs)},
            "spam_probability": spam_p,
        }


def load_email_model(path: str | Path) -> EmailModel | None:
    path = Path(path)
    if not path.exists():
        return None
    return EmailModel(joblib.load(path))
