"""Cipher scoring, policy management, and operations API."""

from __future__ import annotations

import csv
import hmac
import io
import json
import os
import re
import time
from collections import OrderedDict, deque
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, ValidationError, field_validator

from cipher.engine import ScamShieldEngine
from cipher.ensemble import load_ensemble
from cipher.links import LinkCheck, load_phishing_urls
from cipher.pii import redact_pii
from cipher.policy import Action, CustomRule, MatchType, PolicyConfig, Verdict
from cipher.storage import ScamShieldStore

ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"

LGB_PATH = MODELS_DIR / "lightgbm.joblib"
FT_PATH = MODELS_DIR / "fasttext.bin"
META_PATH = MODELS_DIR / "meta_learner.joblib"


def load_dashboard_data() -> dict[str, Any]:
    """Load and format dashboard metrics from precomputed JSON files."""
    files_to_check = [
        RESULTS_DIR / "class_distribution.json",
        RESULTS_DIR / "feature_importance.json",
        RESULTS_DIR / "baseline_metrics.json",
        RESULTS_DIR / "lightgbm_metrics.json",
        RESULTS_DIR / "fasttext_metrics.json",
        RESULTS_DIR / "ensemble_metrics.json",
        RESULTS_DIR / "confusion_matrix.json",
        RESULTS_DIR / "latency_percentiles.json",
    ]

    for p in files_to_check:
        if not p.exists():
            raise RuntimeError(f"Dashboard artifact missing: {p}")

    class_distribution = json.loads((RESULTS_DIR / "class_distribution.json").read_text(encoding="utf-8"))
    feature_importance = json.loads((RESULTS_DIR / "feature_importance.json").read_text(encoding="utf-8"))
    confusion_matrix = json.loads((RESULTS_DIR / "confusion_matrix.json").read_text(encoding="utf-8"))
    latency_percentiles = json.loads((RESULTS_DIR / "latency_percentiles.json").read_text(encoding="utf-8"))

    models = ["baseline", "lightgbm", "fasttext", "ensemble"]
    metrics_by_model = {}

    for model_name in models:
        path = RESULTS_DIR / f"{model_name}_metrics.json"
        raw_data = json.loads(path.read_text(encoding="utf-8"))
        per_class = raw_data.get("per_class", {})
        metrics_by_model[model_name] = {
            "macro_f1": float(raw_data.get("macro_f1", 0.0)),
            "legit_f1": float(per_class.get("legit", {}).get("f1-score", 0.0)),
            "spam_f1": float(per_class.get("spam", {}).get("f1-score", 0.0)),
            "scam_f1": float(per_class.get("scam", {}).get("f1-score", 0.0)),
        }

    return {
        "class_distribution": class_distribution,
        "feature_importance": feature_importance,
        "metrics_by_model": metrics_by_model,
        "confusion_matrix": confusion_matrix,
        "latency_percentiles": latency_percentiles,
    }


MAX_BATCH_SIZE = 500
KEY_EXEMPT_PATHS = {"/health", "/docs", "/openapi.json", "/redoc"}


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    app.state.ensemble = load_ensemble(LGB_PATH, FT_PATH, META_PATH)
    app.state.dashboard_data = load_dashboard_data()
    app.state.db_path = (
        os.getenv("CIPHER_DB_PATH")
        or os.getenv("SCAMSHIELD_DB_PATH")
        or ROOT / "data" / "cipher.db"
    )
    app.state.store = ScamShieldStore(app.state.db_path)
    app.state.engine = ScamShieldEngine(
        app.state.ensemble, app.state.store,
        phishing_urls=load_phishing_urls(os.getenv("CIPHER_PHISHING_URLS")),
    )
    from cipher.email_model import load_email_model
    from cipher.url_model import load_url_model

    app.state.email_model = load_email_model(MODELS_DIR / "email_model.joblib")
    app.state.url_model = load_url_model(MODELS_DIR / "url_model.joblib")
    app.state.started_at = time.time()
    app.state.policy_write_lock = Lock()
    app.state.api_key = (
        os.getenv("CIPHER_API_KEY") or os.getenv("SCAMSHIELD_API_KEY") or ""
    ).encode("utf-8")
    try:
        app.state.rate_limit = max(
            0, int(os.getenv("CIPHER_RATE_LIMIT_RPM") or os.getenv("SCAMSHIELD_RATE_LIMIT_RPM") or "0")
        )
    except ValueError:
        app.state.rate_limit = 0
    app.state.request_windows = OrderedDict()
    yield


app = FastAPI(
    title="Cipher API",
    description="Real-time SMS Scam/Spam Detection API and Analytics Dashboard Backend",
    version="1.0.0",
    lifespan=lifespan,
)


def rate_limit_exceeded(windows: OrderedDict[str, deque[float]], ip: str, limit: int) -> bool:
    now = time.monotonic()
    cutoff = now - 60
    # Entries are ordered by their last accepted request.
    while windows and next(iter(windows.values()))[-1] <= cutoff:
        windows.popitem(last=False)
    window = windows.setdefault(ip, deque())
    while window and window[0] <= cutoff:
        window.popleft()
    if len(window) >= limit:
        return True
    window.append(now)
    windows.move_to_end(ip)
    return False


@app.middleware("http")
async def enforce_access(request: Request, call_next) -> Response:
    path = request.url.path
    if request.method != "OPTIONS" and path != "/health":
        state = request.app.state
        if state.rate_limit:
            ip = request.client.host if request.client else "unknown"
            if rate_limit_exceeded(state.request_windows, ip, state.rate_limit):
                return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
        if state.api_key and path not in KEY_EXEMPT_PATHS:
            provided = request.headers.get("X-API-Key", "").encode("utf-8")
            if not hmac.compare_digest(provided, state.api_key):
                return JSONResponse({"detail": "Invalid or missing API key"}, status_code=401)
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.getenv(
            "CORS_ALLOWED_ORIGIN", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScoreItem(BaseModel):
    message: str = Field(min_length=1, max_length=2000, description="SMS text to classify")
    sender_id: str | None = None

    @field_validator("message")
    @classmethod
    def require_nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message cannot be empty or whitespace only.")
        return value


class ScoreOptions(BaseModel):
    tenant_id: str = "default"
    record_audit: bool = True


class LinkRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2000, description="One HTTP(S) URL or bare domain")


class ScoreRequest(ScoreItem, ScoreOptions):
    pass


class ScoreResponse(BaseModel):
    prediction: str
    probabilities: dict[str, float]
    top_signals: list[str]
    latency_ms: float
    verdict: Verdict
    risk_score: float
    scam_category: str
    policy_reason: str
    matched_rules: list[str]
    signal_details: list[dict[str, Any]]
    model_breakdown: dict[str, Any]
    sender_analysis: dict[str, Any]
    url_analysis: dict[str, Any]
    obfuscation: dict[str, Any]
    redacted_message: str
    pii_detected: bool
    pii_entities: dict[str, int]
    audit_id: str | None


class BatchScoreRequest(ScoreOptions):
    items: list[ScoreItem] = Field(min_length=1, max_length=MAX_BATCH_SIZE)


class CSVScoreRequest(ScoreOptions):
    csv_text: str


class BatchSummary(BaseModel):
    total: int
    prediction_counts: dict[str, int]
    verdict_counts: dict[str, int]
    avg_latency_ms: float
    total_latency_ms: float


class BatchScoreResponse(BaseModel):
    results: list[ScoreResponse]
    summary: BatchSummary


class FeedbackRequest(BaseModel):
    correct_label: Literal["legit", "spam", "scam"]
    original_prediction: str
    message: str | None = None
    redacted_message: str | None = None
    audit_id: str | None = None
    sender_id: str | None = None
    reporter: str = "analyst"
    notes: str = ""


class CustomRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    pattern: str = Field(min_length=1, max_length=300)
    match_type: MatchType
    action: Action
    category: str = "custom_rule"
    enabled: bool = True


class CustomRulePatch(BaseModel):
    name: str | None = None
    pattern: str | None = None
    match_type: MatchType | None = None
    action: Action | None = None
    category: str | None = None
    enabled: bool | None = None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/details")
def health_details(request: Request) -> dict[str, Any]:
    state = request.app.state
    return {
        "status": "ok",
        "uptime_seconds": round(time.time() - state.started_at, 2),
        "models_loaded": True,
        "db_path": str(state.db_path),
        "policy_rules_count": len(state.engine.get_policy().custom_rules),
        "total_scored": state.store.get_ops_summary()["total_scored"],
    }


class EmailRequest(BaseModel):
    subject: str = Field(default="", max_length=500)
    text: str = Field(min_length=1, max_length=20000)


class UrlScoreResponse(BaseModel):
    url: str
    domain: str | None
    heuristic_verdict: str
    heuristic_reasons: list[str]
    heuristic_signals: list[str]
    model_phishing_probability: float | None
    model_verdict: str | None
    latency_ms: float


@app.post("/score/link", response_model=LinkCheck)
def score_link(request: Request, payload: LinkRequest) -> LinkCheck:
    """Inspect one address locally. Never open the site or record an audit entry."""
    result = request.app.state.engine.check_link(payload.url)
    if result is None:
        raise HTTPException(422, "Enter a single HTTP(S) link or domain.")
    return result


@app.post("/score/url", response_model=UrlScoreResponse)
def score_url(request: Request, payload: LinkRequest) -> dict[str, Any]:
    """Heuristic link check plus the trained URL model. Never opens the site."""
    started = time.perf_counter()
    result = request.app.state.engine.check_link(payload.url)
    if result is None:
        raise HTTPException(422, "Enter a single HTTP(S) link or domain.")
    model = getattr(request.app.state, "url_model", None)
    prediction = model.predict(payload.url) if model else {"phishing_probability": None, "model_verdict": None}
    return {
        "url": payload.url,
        "domain": result.domain,
        "heuristic_verdict": result.verdict,
        "heuristic_reasons": result.reasons,
        "heuristic_signals": result.signals,
        "model_phishing_probability": prediction["phishing_probability"],
        "model_verdict": prediction["model_verdict"],
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
    }


@app.post("/score/email")
def score_email(request: Request, payload: EmailRequest) -> dict[str, Any]:
    """Score an email (subject + body) with the email-specific model."""
    started = time.perf_counter()
    model = getattr(request.app.state, "email_model", None)
    if model is None:
        raise HTTPException(503, "Email model not trained. Run scripts/train_email_url.py.")
    result = model.predict(payload.subject, payload.text)
    return {
        **result,
        "subject": payload.subject or None,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
    }


@app.post("/score", response_model=ScoreResponse)
def score(request: Request, payload: ScoreRequest) -> dict[str, Any]:
    return request.app.state.engine.score(**payload.model_dump())


def run_batch(engine: ScamShieldEngine, payload: BatchScoreRequest) -> dict[str, Any]:
    started = time.perf_counter()
    batch = engine.score_batch(**payload.model_dump())
    batch["summary"]["total_latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    batch["summary"]["avg_latency_ms"] = round(
        sum(item["latency_ms"] for item in batch["results"]) / len(batch["results"]), 2
    )
    return batch


@app.post("/score/batch", response_model=BatchScoreResponse)
def score_batch(request: Request, payload: BatchScoreRequest) -> dict[str, Any]:
    return run_batch(request.app.state.engine, payload)


@app.post("/score/csv", response_model=BatchScoreResponse)
def score_csv(request: Request, payload: CSVScoreRequest) -> dict[str, Any]:
    reader = csv.DictReader(io.StringIO(payload.csv_text.lstrip("\ufeff"), newline=""), strict=True)
    items = []
    try:
        headers = {name.strip().casefold(): name for name in reader.fieldnames or []}
        message_key = next((headers[key] for key in ("message", "text", "sms") if key in headers), None)
        sender_key = next((headers[key] for key in ("sender_id", "sender") if key in headers), None)
        if message_key is None:
            raise HTTPException(422, "CSV requires a message, text, or sms column.")
        for row in reader:
            if not any(cell.strip() for cell in row.values() if isinstance(cell, str)) and not any(
                cell.strip() for cell in row.get(None, [])
            ):
                continue
            if len(items) >= MAX_BATCH_SIZE:
                raise HTTPException(422, f"CSV cannot contain more than {MAX_BATCH_SIZE} messages.")
            items.append({
                "message": row[message_key],
                "sender_id": row.get(sender_key) or None,
            })
        batch = BatchScoreRequest(
            items=items, tenant_id=payload.tenant_id, record_audit=payload.record_audit,
        )
    except csv.Error as exc:
        raise HTTPException(422, f"Invalid CSV: {exc}") from exc
    except ValidationError as exc:
        raise HTTPException(422, "CSV requires 1 to 500 messages of 1 to 2000 characters.") from exc
    return run_batch(request.app.state.engine, batch)


@app.get("/dashboard-data")
def dashboard_data(request: Request) -> dict[str, Any]:
    return request.app.state.dashboard_data


@app.get("/audit")
def audit(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    verdict: str | None = None,
    prediction: str | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    return request.app.state.store.list_audit_logs(
        limit=limit, offset=offset, verdict=verdict, prediction=prediction, search=search,
    )


@app.get("/review-queue")
def review_queue(request: Request, limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    items = request.app.state.store.get_review_queue(limit=limit)
    return {"items": items, "total": len(items)}


@app.post("/feedback")
def submit_feedback(request: Request, payload: FeedbackRequest) -> dict[str, Any]:
    store = request.app.state.store
    message = payload.redacted_message
    if not (message and message.strip()) and payload.message and payload.message.strip():
        message = redact_pii(payload.message).redacted_text
    if not (message and message.strip()) and payload.audit_id:
        audit_entry = store.get_audit_entry(payload.audit_id)
        if audit_entry:
            message = audit_entry["redacted_message"]
    if not (message and message.strip()):
        raise HTTPException(422, "Provide a message, redacted message, or existing audit ID.")
    return store.submit_feedback(
        correct_label=payload.correct_label,
        original_prediction=payload.original_prediction,
        redacted_message=message,
        audit_id=payload.audit_id,
        sender_id=redact_pii(payload.sender_id).redacted_text if payload.sender_id is not None else None,
        reporter=payload.reporter,
        notes=payload.notes,
    )


@app.get("/feedback")
def list_feedback(request: Request, limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    items = request.app.state.store.list_feedback(limit=limit)
    return {"items": items, "total": len(items)}


@app.get("/feedback/export")
def export_feedback(request: Request) -> PlainTextResponse:
    return PlainTextResponse(
        request.app.state.store.export_feedback_jsonl(),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="cipher_feedback.jsonl"'},
    )


@app.get("/policy")
def get_policy(request: Request) -> PolicyConfig:
    return request.app.state.engine.get_policy()


def validate_regex(rule: CustomRule) -> None:
    if rule.match_type == "regex":
        try:
            re.compile(rule.pattern, re.IGNORECASE)
        except (re.error, OverflowError, RecursionError) as exc:
            raise HTTPException(422, f"Invalid regex: {exc}") from exc


@app.put("/policy")
def update_policy(request: Request, payload: PolicyConfig) -> PolicyConfig:
    if payload.scam_review_threshold > payload.scam_block_threshold:
        raise HTTPException(422, "Review threshold must be at most the block threshold.")
    for rule in payload.custom_rules:
        validate_regex(rule)
    with request.app.state.policy_write_lock:
        return request.app.state.engine.update_policy(payload)


@app.get("/rules")
def list_rules(request: Request) -> dict[str, list[CustomRule]]:
    return {"rules": request.app.state.engine.get_policy().custom_rules}


@app.post("/rules", status_code=201)
def create_rule(request: Request, payload: CustomRuleCreate) -> CustomRule:
    rule = CustomRule(**payload.model_dump())
    validate_regex(rule)
    state = request.app.state
    with state.policy_write_lock:
        policy = state.engine.get_policy()
        policy.custom_rules.append(rule)
        state.engine.update_policy(policy)
    return rule


def find_rule_index(policy: PolicyConfig, rule_id: str) -> int:
    for index, rule in enumerate(policy.custom_rules):
        if rule.id == rule_id:
            return index
    raise HTTPException(404, "Rule not found.")


@app.patch("/rules/{rule_id}")
def update_rule(request: Request, rule_id: str, payload: CustomRulePatch) -> CustomRule:
    state = request.app.state
    with state.policy_write_lock:
        policy = state.engine.get_policy()
        index = find_rule_index(policy, rule_id)
        fields = policy.custom_rules[index].model_dump()
        fields.update(payload.model_dump(exclude_unset=True))
        try:
            rule = CustomRule.model_validate(fields)
        except ValidationError as exc:
            raise HTTPException(422, "Invalid rule fields.") from exc
        validate_regex(rule)
        policy.custom_rules[index] = rule
        state.engine.update_policy(policy)
    return rule


@app.delete("/rules/{rule_id}")
def delete_rule(request: Request, rule_id: str) -> dict[str, str]:
    state = request.app.state
    with state.policy_write_lock:
        policy = state.engine.get_policy()
        del policy.custom_rules[find_rule_index(policy, rule_id)]
        state.engine.update_policy(policy)
    return {"deleted": rule_id}


@app.get("/ops/summary")
def ops_summary(request: Request) -> dict[str, Any]:
    return request.app.state.store.get_ops_summary()


@app.get("/benchmark")
def benchmark() -> Any:
    try:
        report = json.loads((RESULTS_DIR / "benchmark_metrics.json").read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise HTTPException(404, "Benchmark metrics unavailable.") from exc
    external = RESULTS_DIR / "external_benchmark.json"
    if external.exists():
        try:
            report["external_benchmarks"] = json.loads(external.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    trained = RESULTS_DIR / "trained_models_metrics.json"
    if trained.exists():
        try:
            report["trained_models"] = json.loads(trained.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    return report


@app.get("/metrics")
def metrics(request: Request) -> PlainTextResponse:
    ops = request.app.state.store.get_ops_summary()
    lines = ["# TYPE cipher_scored_total counter", f"cipher_scored_total {ops['total_scored']}"]
    for metric, label, counts in (
        ("cipher_verdict_total", "verdict", ops["verdict_counts"]),
        ("cipher_prediction_total", "label", ops["prediction_counts"]),
    ):
        lines.append(f"# TYPE {metric} counter")
        lines.extend(f"{metric}{{{label}={json.dumps(value)}}} {count}" for value, count in counts.items())
    for metric, key, metric_type in (
        ("cipher_review_queue_size", "review_queue_size", "gauge"),
        ("cipher_feedback_total", "feedback_count", "counter"),
        ("cipher_false_positives_total", "false_positive_count", "counter"),
        ("cipher_false_negatives_total", "false_negative_count", "counter"),
        ("cipher_latency_avg_ms", "avg_latency_ms", "gauge"),
        ("cipher_latency_p95_ms", "p95_latency_ms", "gauge"),
    ):
        lines.extend((f"# TYPE {metric} {metric_type}", f"{metric} {ops[key]}"))
    return PlainTextResponse(
        "\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8",
    )
