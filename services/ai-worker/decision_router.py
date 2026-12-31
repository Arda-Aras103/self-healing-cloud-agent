"""Zero-output-token incident policy router powered by Gemini Decision 2.

Evaluates structured log entries in a single parallel Decisions API call
(severity choice, allowlisted action choice, human-escalation probability,
and blast-radius rubric score) while preserving all safety guardrails.
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
from typing import Any

from analyzer import ALLOWED_ACTIONS, VALID_SEVERITIES, AnalysisResult, deterministic_analyze

LOGGER = logging.getLogger(__name__)
DECISION_MODEL = "gemini-decision-2"
PROD_ENVS = frozenset({"prod", "production"})

INCIDENT_DECISION_SPEC: dict[str, dict[str, Any]] = {
    "severity": {
        "type": "choice",
        "instructions": "Classify the operational severity of this cloud service log event.",
        "criteria": {
            "LOW": "Informational or benign event with no user impact.",
            "MEDIUM": "Degraded performance or warning that does not cause immediate outage.",
            "HIGH": "Service error, disk exhaustion, OOM, or failed dependency needing remediation.",
            "CRITICAL": "Security breach, data corruption, kernel panic, or production outage.",
        },
    },
    "action": {
        "type": "choice",
        "instructions": "Select the single safest allowlisted remediation action.",
        "criteria": {
            "restart_service": "Service crash, hang, timeout, or 503 unresponsive process.",
            "clear_cache": "Memory leak, OOM pressure, or cache saturation.",
            "cleanup_disk": "Disk full, no space left, or log volume >= 90%.",
            "check_db_connections": "Database deadlock, connection pool exhaustion, or DB timeout.",
            "escalate_human": "Security breach, data corruption, production env, or ambiguous root cause.",
            "no_action": "Healthy INFO/DEBUG log requiring no intervention.",
        },
    },
    "needs_human_escalation": {
        "type": "noul",
        "instructions": "Should this incident bypass automated remediation and escalate directly to a human?",
        "criteria": {
            "true_description": "Security/integrity threat, production environment, or unclear blast radius.",
            "false_description": "Routine non-production operational fault with a safe allowlisted playbook.",
        },
    },
    "blast_radius": {
        "type": "score",
        "instructions": "Rate potential blast radius from 1 (isolated/benign) to 5 (cluster-wide/prod outage).",
        "criteria": [
            "1: Benign/no impact",
            "2: Single non-critical dev process",
            "3: Staging service degradation",
            "4: Multi-service or persistent storage risk",
            "5: Production outage or security/data integrity breach",
        ],
    },
}


@dataclass(frozen=True)
class PolicyDecision:
    result: AnalysisResult
    escalation_probability: float
    blast_radius_score: int
    guardrail_overridden: bool


def apply_policy_guardrails(
    log_entry: dict[str, Any],
    *,
    severity: str,
    action: str,
    escalation_prob: float,
    blast_radius: int,
    escalation_threshold: float = 0.70,
    source: str = "gemini_decision_2",
) -> PolicyDecision:
    """Enforce strict allowlist, prod double-gate, and calibrated escalation threshold."""
    env = str(log_entry.get("environment", "")).strip().lower()
    service = str(log_entry.get("service", "unknown-service")).strip() or "unknown-service"
    sev = severity.strip().upper()
    act = action.strip().lower()
    overridden = False

    if sev not in VALID_SEVERITIES:
        sev = "HIGH"
        overridden = True
    if act not in ALLOWED_ACTIONS:
        act = "escalate_human"
        overridden = True

    if env in PROD_ENVS and act != "no_action":
        act = "escalate_human"
        overridden = True
    elif escalation_prob >= escalation_threshold and act != "no_action":
        act = "escalate_human"
        overridden = True
    elif blast_radius >= 5 and act != "no_action":
        act = "escalate_human"
        overridden = True

    diagnosis = (
        f"Decision-2 policy route for {service} (env={env or 'unknown'}): "
        f"severity={sev}, action={act}, escalation_p={escalation_prob:.2f}, blast={blast_radius}/5"
        + (" [guardrail-overridden]" if overridden else "")
    )
    return PolicyDecision(
        result=AnalysisResult(severity=sev, action=act, diagnosis=diagnosis, source=source),
        escalation_probability=round(max(0.0, min(1.0, escalation_prob)), 4),
        blast_radius_score=max(1, min(5, int(blast_radius))),
        guardrail_overridden=overridden,
    )


class DecisionPolicyRouter:
    """Routes cloud incidents via Gemini Decision 2 with deterministic fallback."""

    def __init__(
        self,
        api_key: str = "",
        escalation_threshold: float = 0.70,
        client: Any | None = None,
    ) -> None:
        self.api_key = api_key.strip()
        self.escalation_threshold = escalation_threshold
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self.api_key:
            return None
        from google import genai  # lazy import

        self._client = genai.Client(
            api_key=self.api_key,
            http_options={"api_version": "v1beta"},
        )
        return self._client

    def route(self, log_entry: dict[str, Any]) -> PolicyDecision:
        client = self._get_client()
        if client is None:
            fb = deterministic_analyze(log_entry)
            is_prod = str(log_entry.get("environment", "")).strip().lower() in PROD_ENVS
            esc_p = 0.95 if (is_prod or fb.action == "escalate_human") else 0.15
            blast = 5 if fb.severity == "CRITICAL" else (3 if fb.severity == "HIGH" else 1)
            return apply_policy_guardrails(
                log_entry,
                severity=fb.severity,
                action=fb.action,
                escalation_prob=esc_p,
                blast_radius=blast,
                escalation_threshold=self.escalation_threshold,
                source="rule_fallback",
            )

        payload_text = (
            f"service={log_entry.get('service', 'unknown')}\n"
            f"environment={log_entry.get('environment', 'unknown')}\n"
            f"level={log_entry.get('level', 'INFO')}\n"
            f"message={log_entry.get('message', '')}"
        )
        try:
            resp = client.decisions.create(
                model=DECISION_MODEL,
                contents=payload_text,
                decisions=INCIDENT_DECISION_SPEC,
            )
            results = getattr(resp, "results", None) or {}
            sev = str(getattr(results.get("severity"), "choice", "HIGH"))
            act = str(getattr(results.get("action"), "choice", "escalate_human"))
            esc_p = float(getattr(results.get("needs_human_escalation"), "probability", 1.0))
            blast = int(getattr(results.get("blast_radius"), "score", 3))
            return apply_policy_guardrails(
                log_entry,
                severity=sev,
                action=act,
                escalation_prob=esc_p,
                blast_radius=blast,
                escalation_threshold=self.escalation_threshold,
                source="gemini_decision_2",
            )
        except Exception as exc:
            LOGGER.warning("Decision-2 call failed (%s); falling back to rules", exc)
            fb = deterministic_analyze(log_entry)
            return apply_policy_guardrails(
                log_entry,
                severity=fb.severity,
                action=fb.action,
                escalation_prob=0.9 if fb.action == "escalate_human" else 0.2,
                blast_radius=4 if fb.severity in {"HIGH", "CRITICAL"} else 1,
                escalation_threshold=self.escalation_threshold,
                source="rule_fallback",
            )
