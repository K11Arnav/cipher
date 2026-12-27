"""SQLite storage layer (Pillar 2) for ScamShield / Cipher.

Persists audit logs, analyst feedback, and the active policy configuration in a
single lightweight WAL-mode SQLite database using only the standard library.
All public methods are serialized through an ``RLock`` and each operation uses
its own short-lived connection with a 10-second busy timeout, which keeps the
store safe for multi-threaded API workers without sharing connections across
threads.
"""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import uuid
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from pydantic import ValidationError

from cipher.policy import PolicyConfig

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    sender_id TEXT,
    redacted_message TEXT NOT NULL,
    message_hash TEXT NOT NULL,
    prediction TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score REAL NOT NULL,
    scam_category TEXT NOT NULL,
    probabilities_json TEXT NOT NULL,
    signals_json TEXT NOT NULL,
    pii_redacted_json TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    tenant_id TEXT DEFAULT 'default',
    reviewed INTEGER DEFAULT 0,
    reviewed_label TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_verdict ON audit_logs (verdict);
CREATE INDEX IF NOT EXISTS idx_audit_logs_reviewed ON audit_logs (reviewed);

CREATE TABLE IF NOT EXISTS feedback (
    id TEXT PRIMARY KEY,
    audit_id TEXT,
    created_at TEXT NOT NULL,
    sender_id TEXT,
    redacted_message TEXT NOT NULL,
    original_prediction TEXT NOT NULL,
    correct_label TEXT NOT NULL,
    reporter TEXT DEFAULT 'analyst',
    notes TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_feedback_created_at ON feedback (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_feedback_audit_id ON feedback (audit_id);

CREATE TABLE IF NOT EXISTS policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

_REVIEW_QUEUE_WHERE = (
    "reviewed = 0 AND (verdict = 'FLAG_REVIEW' OR risk_score BETWEEN 35 AND 75)"
)


def _utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string with a ``Z`` suffix."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _json_default(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump()
    return str(value)


def _loads_or_default(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return default


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _audit_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "sender_id": row["sender_id"],
        "redacted_message": row["redacted_message"],
        "message_hash": row["message_hash"],
        "prediction": row["prediction"],
        "verdict": row["verdict"],
        "risk_score": float(row["risk_score"]),
        "scam_category": row["scam_category"],
        "probabilities": _loads_or_default(row["probabilities_json"], {}),
        "signals": _loads_or_default(row["signals_json"], []),
        "pii_redacted": _loads_or_default(row["pii_redacted_json"], {}),
        "latency_ms": float(row["latency_ms"]),
        "tenant_id": row["tenant_id"],
        "reviewed": bool(row["reviewed"]),
        "reviewed_label": row["reviewed_label"],
    }


def _feedback_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "audit_id": row["audit_id"],
        "created_at": row["created_at"],
        "sender_id": row["sender_id"],
        "redacted_message": row["redacted_message"],
        "original_prediction": row["original_prediction"],
        "correct_label": row["correct_label"],
        "reporter": row["reporter"],
        "notes": row["notes"],
    }


def _extract_signal_ids(signals: Any) -> list[str]:
    """Normalize stored signal payloads into a list of signal identifiers."""
    if isinstance(signals, dict):
        if set(signals.keys()) == {"signals"} and isinstance(
            signals["signals"], (list, tuple, set)
        ):
            return _extract_signal_ids(signals["signals"])
        return [str(key) for key, value in signals.items() if value]
    if isinstance(signals, (list, tuple, set)):
        signal_ids: list[str] = []
        for item in signals:
            if isinstance(item, str):
                if item:
                    signal_ids.append(item)
            elif isinstance(item, dict):
                for key in ("id", "signal", "name"):
                    value = item.get(key)
                    if isinstance(value, str) and value:
                        signal_ids.append(value)
                        break
        return signal_ids
    if isinstance(signals, str) and signals:
        return [signals]
    return []


def _percentile_nearest_rank(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil((pct / 100.0) * len(sorted_values)))
    return float(sorted_values[min(rank, len(sorted_values)) - 1])


class ScamShieldStore:
    """Thread-safe SQLite store for audit logs, feedback, and policy state."""

    def __init__(self, db_path: Path | str) -> None:
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None
        if str(db_path) == ":memory:":
            self.db_path: Path | None = None
            self._memory_conn = sqlite3.connect(
                ":memory:", timeout=10.0, check_same_thread=False
            )
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.execute("PRAGMA foreign_keys = ON")
        else:
            self.db_path = Path(db_path)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
            conn = self._memory_conn
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            return

        assert self.db_path is not None
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 10000")
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            if self._memory_conn is None:
                conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(_SCHEMA_SQL)

    # ------------------------------------------------------------------
    # Audit logging
    # ------------------------------------------------------------------
    def log_audit(
        self,
        sender_id: str | None,
        redacted_message: str,
        message_hash: str,
        prediction: str,
        verdict: str,
        risk_score: float,
        scam_category: str,
        probabilities: dict[str, float],
        signals: list[str] | dict[str, Any] | Any,
        pii_redacted: dict[str, Any] | list[Any] | Any,
        latency_ms: float,
        tenant_id: str = "default",
    ) -> str:
        """Persist an audit record and return its generated ``audit_id``."""
        audit_id = str(uuid.uuid4())
        created_at = _utc_now_iso()
        probabilities_json = json.dumps(
            probabilities if probabilities is not None else {}, default=_json_default
        )
        signals_json = json.dumps(
            signals if signals is not None else [], default=_json_default
        )
        pii_json = json.dumps(
            pii_redacted if pii_redacted is not None else {}, default=_json_default
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    id, created_at, sender_id, redacted_message, message_hash,
                    prediction, verdict, risk_score, scam_category,
                    probabilities_json, signals_json, pii_redacted_json,
                    latency_ms, tenant_id, reviewed, reviewed_label
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)
                """,
                (
                    audit_id,
                    created_at,
                    sender_id,
                    redacted_message,
                    message_hash,
                    prediction,
                    verdict,
                    float(risk_score),
                    scam_category,
                    probabilities_json,
                    signals_json,
                    pii_json,
                    float(latency_ms),
                    tenant_id or "default",
                ),
            )
        return audit_id

    def get_audit_entry(self, audit_id: str) -> dict[str, Any] | None:
        """Return a decoded audit entry or ``None`` if it does not exist."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_logs WHERE id = ?", (audit_id,)
            ).fetchone()
        return _audit_row_to_dict(row) if row is not None else None

    def list_audit_logs(
        self,
        limit: int = 50,
        offset: int = 0,
        verdict: str | None = None,
        prediction: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Return paginated, newest-first audit logs with optional filters."""
        limit = max(1, int(limit))
        offset = max(0, int(offset))

        clauses: list[str] = []
        params: list[Any] = []
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        if prediction is not None:
            clauses.append("prediction = ?")
            params.append(prediction)
        if search:
            escaped = _escape_like(search.strip())
            if escaped:
                pattern = f"%{escaped}%"
                clauses.append(
                    "(redacted_message LIKE ? ESCAPE '\\' "
                    "OR COALESCE(sender_id, '') LIKE ? ESCAPE '\\')"
                )
                params.extend([pattern, pattern])

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock, self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM audit_logs{where_sql}", params
            ).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM audit_logs{where_sql} "
                "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()

        return {
            "items": [_audit_row_to_dict(row) for row in rows],
            "total": int(total),
            "limit": limit,
            "offset": offset,
        }

    def get_review_queue(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return unreviewed items needing analyst attention, newest first."""
        limit = max(1, int(limit))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_logs WHERE {_REVIEW_QUEUE_WHERE} "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_audit_row_to_dict(row) for row in rows]

    # ------------------------------------------------------------------
    # Analyst feedback
    # ------------------------------------------------------------------
    def submit_feedback(
        self,
        correct_label: str,
        redacted_message: str,
        original_prediction: str,
        audit_id: str | None = None,
        sender_id: str | None = None,
        reporter: str = "analyst",
        notes: str = "",
    ) -> dict[str, Any]:
        """Store analyst feedback and mark the linked audit row reviewed."""
        feedback_id = str(uuid.uuid4())
        created_at = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO feedback (
                    id, audit_id, created_at, sender_id, redacted_message,
                    original_prediction, correct_label, reporter, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback_id,
                    audit_id,
                    created_at,
                    sender_id,
                    redacted_message,
                    original_prediction,
                    correct_label,
                    reporter or "analyst",
                    notes or "",
                ),
            )
            if audit_id:
                conn.execute(
                    "UPDATE audit_logs SET reviewed = 1, reviewed_label = ? "
                    "WHERE id = ?",
                    (correct_label, audit_id),
                )
            row = conn.execute(
                "SELECT * FROM feedback WHERE id = ?", (feedback_id,)
            ).fetchone()
        return _feedback_row_to_dict(row)

    def list_feedback(self, limit: int = 100) -> list[dict[str, Any]]:
        """List feedback submissions, newest first."""
        limit = max(1, int(limit))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM feedback "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_feedback_row_to_dict(row) for row in rows]

    def export_feedback_jsonl(self) -> str:
        """Export all feedback as JSON Lines suitable for model retraining."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM feedback ORDER BY created_at ASC, rowid ASC"
            ).fetchall()
        lines: list[str] = []
        for row in rows:
            record = {
                "text": row["redacted_message"],
                "label": row["correct_label"],
                "original_prediction": row["original_prediction"],
                "sender_id": row["sender_id"],
                "created_at": row["created_at"],
                "notes": row["notes"],
            }
            lines.append(json.dumps(record, ensure_ascii=False))
        return "\n".join(lines) + ("\n" if lines else "")

    # ------------------------------------------------------------------
    # Operations summary
    # ------------------------------------------------------------------
    def get_ops_summary(self) -> dict[str, Any]:
        """Aggregate operational metrics for the analyst dashboard."""
        with self._lock, self._connect() as conn:
            total_scored = int(
                conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            )

            verdict_counts = {"ALLOW": 0, "FLAG_REVIEW": 0, "BLOCK": 0}
            for row in conn.execute(
                "SELECT verdict, COUNT(*) AS count FROM audit_logs GROUP BY verdict"
            ):
                verdict_counts[row["verdict"]] = int(row["count"])

            prediction_counts = {"legit": 0, "spam": 0, "scam": 0}
            for row in conn.execute(
                "SELECT prediction, COUNT(*) AS count FROM audit_logs "
                "GROUP BY prediction"
            ):
                prediction_counts[row["prediction"]] = int(row["count"])

            category_counts = {
                row["scam_category"]: int(row["count"])
                for row in conn.execute(
                    "SELECT scam_category, COUNT(*) AS count FROM audit_logs "
                    "GROUP BY scam_category ORDER BY count DESC, scam_category ASC"
                )
            }

            review_queue_size = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM audit_logs WHERE {_REVIEW_QUEUE_WHERE}"
                ).fetchone()[0]
            )

            feedback_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE
                        WHEN original_prediction IN ('spam', 'scam')
                             AND correct_label = 'legit'
                        THEN 1 ELSE 0 END), 0) AS false_positives,
                    COALESCE(SUM(CASE
                        WHEN original_prediction = 'legit'
                             AND correct_label IN ('spam', 'scam')
                        THEN 1 ELSE 0 END), 0) AS false_negatives,
                    COALESCE(SUM(CASE
                        WHEN original_prediction = correct_label
                        THEN 1 ELSE 0 END), 0) AS agreements
                FROM feedback
                """
            ).fetchone()

            latencies = [
                float(row[0])
                for row in conn.execute(
                    "SELECT latency_ms FROM audit_logs ORDER BY latency_ms ASC"
                )
            ]
            signal_payloads = [
                row[0]
                for row in conn.execute("SELECT signals_json FROM audit_logs")
            ]

        feedback_count = int(feedback_row["total"])
        false_positive_count = int(feedback_row["false_positives"])
        false_negative_count = int(feedback_row["false_negatives"])
        agreement_count = int(feedback_row["agreements"])
        agreement_rate: float | None = (
            agreement_count / feedback_count if feedback_count > 0 else None
        )

        avg_latency_ms = (
            sum(latencies) / len(latencies) if latencies else 0.0
        )
        p95_latency_ms = (
            _percentile_nearest_rank(latencies, 95.0) if latencies else 0.0
        )

        signal_counter: Counter[str] = Counter()
        for raw_payload in signal_payloads:
            parsed = _loads_or_default(raw_payload, [])
            for signal_id in set(_extract_signal_ids(parsed)):
                signal_counter[signal_id] += 1
        top_signals = [
            {"signal": signal_id, "count": count}
            for signal_id, count in signal_counter.most_common(10)
        ]

        return {
            "total_scored": total_scored,
            "verdict_counts": verdict_counts,
            "prediction_counts": prediction_counts,
            "category_counts": category_counts,
            "review_queue_size": review_queue_size,
            "feedback_count": feedback_count,
            "false_positive_count": false_positive_count,
            "false_negative_count": false_negative_count,
            "agreement_rate": agreement_rate,
            "avg_latency_ms": avg_latency_ms,
            "p95_latency_ms": p95_latency_ms,
            "top_signals": top_signals,
        }

    # ------------------------------------------------------------------
    # Policy persistence
    # ------------------------------------------------------------------
    def load_policy(self) -> PolicyConfig:
        """Load the persisted policy or return defaults when unset/corrupt."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT policy_json FROM policy_state WHERE id = 1"
            ).fetchone()
        if row is None:
            return PolicyConfig()
        try:
            return PolicyConfig.model_validate_json(row["policy_json"])
        except (ValidationError, ValueError, TypeError):
            return PolicyConfig()

    def save_policy(self, policy: PolicyConfig) -> PolicyConfig:
        """Persist ``policy`` as JSON and return it."""
        if not isinstance(policy, PolicyConfig):
            policy = PolicyConfig.model_validate(policy)
        policy_json = policy.model_dump_json()
        updated_at = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policy_state (id, policy_json, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    policy_json = excluded.policy_json,
                    updated_at = excluded.updated_at
                """,
                (policy_json, updated_at),
            )
        return policy


__all__ = ["ScamShieldStore"]
