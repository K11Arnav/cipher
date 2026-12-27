"""Hybrid message scoring with policy evaluation and redacted audit logging."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import Counter
from dataclasses import asdict
from typing import Any

from cipher.ensemble import LABELS, EnsemblePredictor
from cipher.links import LinkCheck
from cipher.pii import redact_pii
from cipher.policy import PolicyConfig, evaluate_policy
from cipher.storage import ScamShieldStore
from cipher.threat_intel import ThreatAnalysis, analyze_message_threats, analyze_urls

VERDICTS = ("ALLOW", "FLAG_REVIEW", "BLOCK")


def _fuse_probabilities(
    ml_probs: dict[str, float],
    threat: ThreatAnalysis,
    policy: PolicyConfig,
    critical: bool,
) -> dict[str, float]:
    # The ensemble rounds its output. Restore unit mass before transferring it.
    total = sum(ml_probs.values())
    probs = {label: ml_probs[label] / total for label in LABELS}
    boost = threat.threat_boost
    promo = any(
        signal.id in {"promotional_pattern", "promotional_marketing"}
        for signal in threat.signals
    )

    if policy.protect_verified_dlt_otps and threat.is_protective_transactional and not critical and boost <= 0:
        probs["legit"] = max(0.92, probs["legit"])
        probs["scam"] = min(0.02, probs["scam"], 1 - probs["legit"])
        probs["spam"] = 1 - probs["legit"] - probs["scam"]
    elif boost > 0 or critical:
        if threat.scam_category == "promotional_spam" and not critical and boost < 0.25:
            if promo:
                strength = min(0.85, 0.55 + boost)
                probs = {label: probability * (1 - strength) for label, probability in probs.items()}
                probs["spam"] += strength
        else:
            # Independent evidence moves existing non-scam mass toward scam.
            strength = max(0.78 if critical else 0.0, 1 - (1 - boost) ** 3.1)
            probs = {label: probability * (1 - strength) for label, probability in probs.items()}
            probs["scam"] += strength
    elif (
        threat.scam_category in {"legit_transactional_otp", "legit_general"}
        and threat.sender_analysis.is_verified_dlt
        and not promo
    ):
        strength = 0.30
        probs = {label: probability * (1 - strength) for label, probability in probs.items()}
        probs["legit"] += strength

    # Allocate the rounding remainder to the largest class to conserve unit mass.
    units = {label: round(probability * 10_000) for label, probability in probs.items()}
    units[max(probs, key=probs.__getitem__)] += 10_000 - sum(units.values())
    return {label: value / 10_000 for label, value in units.items()}


class ScamShieldEngine:
    """Combine the ensemble and threat intelligence under a hot-reloadable policy."""

    def __init__(self, ensemble: EnsemblePredictor, store: ScamShieldStore, *,
                 phishing_urls: frozenset[tuple] = frozenset()) -> None:
        self.phishing_urls = phishing_urls
        self.ensemble = ensemble
        self.store = store
        self._policy_lock = threading.RLock()
        self.policy = self.store.load_policy()

    def get_policy(self) -> PolicyConfig:
        with self._policy_lock:
            return self.policy.model_copy(deep=True)

    def update_policy(self, policy: PolicyConfig) -> PolicyConfig:
        with self._policy_lock:
            self.policy = self.store.save_policy(policy.model_copy(deep=True))
            return self.policy.model_copy(deep=True)

    def check_link(self, url: str) -> LinkCheck | None:
        policy = self.get_policy()
        report = analyze_urls(
            url, set(policy.allowlist_domains), set(policy.blocklist_domains),
            phishing_urls=self.phishing_urls, standalone=True,
        )
        return report.links[0] if report.links else None

    def _analyze(self, message: str, sender_id: str | None, policy: PolicyConfig) -> ThreatAnalysis:
        return analyze_message_threats(
            message,
            sender_id=sender_id,
            allowlist_senders=set(policy.allowlist_senders),
            allowlist_domains=set(policy.allowlist_domains),
            blocklist_senders=set(policy.blocklist_senders),
            blocklist_domains=set(policy.blocklist_domains),
            phishing_urls=self.phishing_urls,
        )

    @staticmethod
    def _model_text(message: str, threat: ThreatAnalysis) -> str:
        if threat.normalization.techniques:
            return threat.normalization.deobfuscated_text
        return message

    def score(
        self,
        message: str,
        sender_id: str | None = None,
        tenant_id: str = "default",
        record_audit: bool = True,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        policy = self.get_policy()
        threat = self._analyze(message, sender_id, policy)
        components = self.ensemble.predict_components(self._model_text(message, threat))
        return self._finish_score(
            message, sender_id, threat, components, policy, tenant_id, record_audit, started,
        )

    def score_batch(
        self,
        items: list[dict[str, Any]],
        tenant_id: str = "default",
        record_audit: bool = True,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        policy = self.get_policy()
        messages = [item["message"] for item in items]
        senders = [item.get("sender_id") for item in items]
        threats = [self._analyze(message, sender, policy) for message, sender in zip(messages, senders)]
        components = self.ensemble.predict_components_batch([
            self._model_text(message, threat) for message, threat in zip(messages, threats)
        ])
        shared_seconds = (time.perf_counter() - started) / max(1, len(items))
        results = [
            self._finish_score(
                message, sender, threat, component, policy, tenant_id, record_audit,
                time.perf_counter() - shared_seconds,
            )
            for message, sender, threat, component in zip(messages, senders, threats, components)
        ]
        predictions = Counter(result["prediction"] for result in results)
        verdicts = Counter(result["verdict"] for result in results)
        return {
            "results": results,
            "summary": {
                "total": len(results),
                "prediction_counts": {label: predictions[label] for label in LABELS},
                "verdict_counts": {verdict: verdicts[verdict] for verdict in VERDICTS},
            },
        }

    def _finish_score(
        self,
        message: str,
        sender_id: str | None,
        threat: ThreatAnalysis,
        components: dict[str, Any],
        policy: PolicyConfig,
        tenant_id: str,
        record_audit: bool,
        started: float,
    ) -> dict[str, Any]:
        sender = threat.sender_analysis
        urls = threat.url_analysis
        critical = (
            any(signal.severity == "critical" for signal in threat.signals)
            or sender.spoofed_target is not None
            or bool(urls.impersonated_brands)
            or threat.threat_boost >= 0.45
        )
        probabilities = _fuse_probabilities(components["probabilities"], threat, policy, critical)
        prediction = max(probabilities, key=probabilities.__getitem__)
        risk = round(min(100.0, (
            90 * probabilities["scam"] + 40 * probabilities["spam"]
            + 10 * max(0.0, threat.threat_boost) + 10 * critical
        )), 1)
        sender_header = sender.normalized_header or sender.raw_sender
        if sender.raw_sender and any(
            sender.raw_sender.casefold() == entry.strip().casefold() for entry in policy.blocklist_senders
        ):
            sender_header = sender.raw_sender
        decision = evaluate_policy(
            probabilities, risk, prediction, policy,
            message=message,
            sender_header=sender_header,
            domains=urls.domains,
            is_verified_dlt=sender.is_verified_dlt,
            is_protective_transactional=threat.is_protective_transactional,
            has_critical_threat=critical,
        )
        # A low SMS score cannot verify an obscured destination. Explicit policy
        # overrides still win, and the independent URL verdict stays visible.
        if (decision.verdict == "ALLOW" and not decision.matched_rules
                and any(link.verdict != "NO_OBVIOUS_RISK" for link in urls.links)):
            decision.verdict = "FLAG_REVIEW"
            decision.reason = "A link is suspicious or its destination could not be verified"
            decision.matched_rules = ["link_review"]
        block_rules = {rule.id for rule in policy.custom_rules if rule.enabled and rule.action == "BLOCK"}
        if decision.verdict == "BLOCK" and any(
            rule == "blocklist_sender" or rule.startswith("blocklist_domain:") or rule in block_rules
            for rule in decision.matched_rules
        ):
            risk = max(risk, 90.0)

        pii = redact_pii(message)
        top_signals = list(dict.fromkeys([
            *components["top_signals"],
            *(signal.id for signal in threat.signals if signal.severity != "safe"),
        ]))
        result = {
            "prediction": prediction,
            "probabilities": probabilities,
            "top_signals": top_signals,
            "verdict": decision.verdict,
            "risk_score": risk,
            "scam_category": threat.scam_category,
            "policy_reason": decision.reason,
            "matched_rules": decision.matched_rules,
            "signal_details": [asdict(signal) for signal in threat.signals],
            "model_breakdown": {
                "lightgbm": components["lightgbm_probabilities"],
                "fasttext": components["fasttext_probabilities"],
                "ml_ensemble": components["probabilities"],
                "hybrid_final": probabilities,
                "threat_boost": threat.threat_boost,
            },
            "sender_analysis": asdict(sender),
            "url_analysis": asdict(urls),
            "obfuscation": asdict(threat.normalization),
            "redacted_message": pii.redacted_text,
            "pii_detected": pii.pii_detected,
            "pii_entities": pii.entities_found,
            "audit_id": None,
        }
        result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        if record_audit:
            result["audit_id"] = self.store.log_audit(
                sender_id=redact_pii(sender_id).redacted_text if sender_id else None,
                redacted_message=pii.redacted_text,
                message_hash=hashlib.sha256(message.encode("utf-8")).hexdigest(),
                prediction=prediction,
                verdict=decision.verdict,
                risk_score=risk,
                scam_category=threat.scam_category,
                probabilities=probabilities,
                signals=top_signals,
                pii_redacted=pii.entities_found,
                latency_ms=result["latency_ms"],
                tenant_id=tenant_id,
            )
            result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
        return result
