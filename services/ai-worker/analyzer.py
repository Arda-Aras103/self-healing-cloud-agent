"""Log analysis engine with Gemini integration and deterministic fallback."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

LOGGER = logging.getLogger(__name__)

VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
ALLOWED_ACTIONS = frozenset(
    {
        "restart_service",
        "clear_cache",
        "cleanup_disk",
        "check_db_connections",
        "escalate_human",
        "no_action",
    }
)

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL)


@dataclass(frozen=True)
class AnalysisResult:
    severity: str
    action: str
    diagnosis: str
    source: str  # "gemini" | "rule_fallback"


def strip_markdown_fences(raw_text: str) -> str:
    """Remove optional ```json ... ``` fences surrounding LLM JSON output."""
    text = raw_text.strip()
    match = _CODE_FENCE_RE.match(text)
    if match:
        return match.group(1).strip()
    return text


def parse_analysis_response(raw_text: str, source: str = "gemini") -> AnalysisResult:
    """Strictly parse and validate structured JSON returned by an LLM."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("empty LLM analysis response")

    cleaned = strip_markdown_fences(raw_text)
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON in LLM response: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("LLM response must be a JSON object")

    severity = str(payload.get("severity", "")).strip().upper()
    action = str(payload.get("action", "")).strip().lower()
    diagnosis = str(payload.get("diagnosis", "")).strip()

    if severity not in VALID_SEVERITIES:
        raise ValueError(f"invalid severity '{severity}'")
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"disallowed action '{action}'")
    if not diagnosis:
        raise ValueError("missing non-empty 'diagnosis' field")

    return AnalysisResult(
        severity=severity,
        action=action,
        diagnosis=diagnosis[:500],
        source=source,
    )


def deterministic_analyze(log_entry: dict[str, Any]) -> AnalysisResult:
    """Rule-based fallback analyzer that guarantees valid structured output."""
    service = str(log_entry.get("service", "unknown-service")).strip() or "unknown-service"
    level = str(log_entry.get("level", "INFO")).strip().upper()
    message = str(log_entry.get("message", "")).strip()
    msg_lower = message.lower()

    if any(k in msg_lower for k in ("unauthorized", "breach", "corrupt", "kernel panic", "tamper", "token signature")):
        return AnalysisResult(
            severity="CRITICAL",
            action="escalate_human",
            diagnosis=f"Potential security or integrity incident on {service}; manual investigation required.",
            source="rule_fallback",
        )

    if any(k in msg_lower for k in ("deadlock", "database", "postgres", "connection pool", "db timeout", "sql")):
        sev = "CRITICAL" if level == "CRITICAL" else "HIGH"
        return AnalysisResult(
            severity=sev,
            action="check_db_connections",
            diagnosis=f"Database contention or connectivity failure detected on {service}.",
            source="rule_fallback",
        )

    if any(k in msg_lower for k in ("disk", "no space left", "filesystem full", "volume", "96%", "99%")):
        return AnalysisResult(
            severity="HIGH",
            action="cleanup_disk",
            diagnosis=f"Disk capacity exhaustion detected on {service}; log/temp cleanup recommended.",
            source="rule_fallback",
        )

    if any(k in msg_lower for k in ("memory leak", "oom", "out of memory", "heap", "cache pressure")):
        return AnalysisResult(
            severity="HIGH",
            action="clear_cache",
            diagnosis=f"Memory or cache pressure detected on {service}; clearing volatile cache recommended.",
            source="rule_fallback",
        )

    if any(k in msg_lower for k in ("connection refused", "timed out", "timeout", "crash", "panic", "segfault", "unresponsive", "503")):
        sev = "CRITICAL" if level == "CRITICAL" else "HIGH"
        return AnalysisResult(
            severity=sev,
            action="restart_service",
            diagnosis=f"Service availability failure detected on {service}; controlled restart recommended.",
            source="rule_fallback",
        )

    if level == "CRITICAL":
        return AnalysisResult(
            severity="CRITICAL",
            action="escalate_human",
            diagnosis=f"Unclassified critical alert on {service}; escalating to human on-call.",
            source="rule_fallback",
        )
    if level == "ERROR":
        return AnalysisResult(
            severity="HIGH",
            action="restart_service",
            diagnosis=f"Application error reported by {service}; controlled service restart suggested.",
            source="rule_fallback",
        )
    if level == "WARNING":
        return AnalysisResult(
            severity="MEDIUM",
            action="no_action",
            diagnosis=f"Warning telemetry observed on {service}; monitor for degradation.",
            source="rule_fallback",
        )

    return AnalysisResult(
        severity="LOW",
        action="no_action",
        diagnosis=f"Routine operational log from {service}; no remediation required.",
        source="rule_fallback",
    )


class LogAnalyzer:
    """Analyzes structured log events using Gemini with deterministic fallback."""

    def __init__(
        self,
        *,
        api_key: str = "",
        model: str = "gemini-2.5-flash",
        ai_mode: str = "auto",
        genai_client: Any = None,
    ) -> None:
        self.api_key = api_key.strip()
        self.model = model.strip() or "gemini-2.5-flash"
        self.ai_mode = ai_mode.strip().lower() if ai_mode else "auto"
        self._client = genai_client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self.api_key:
            return None
        try:
            from google import genai
        except ImportError:
            LOGGER.warning("google-genai package is not installed; using deterministic fallback")
            return None
        self._client = genai.Client(api_key=self.api_key)
        return self._client

    def _build_prompt(self, log_entry: dict[str, Any]) -> str:
        allowed_actions_str = ", ".join(sorted(ALLOWED_ACTIONS))
        allowed_sev_str = ", ".join(sorted(VALID_SEVERITIES))
        return (
            "You are an SRE incident triage assistant. Analyze the log event and return ONLY a JSON object "
            "with keys: severity, action, diagnosis.\n"
            f"- severity MUST be one of: {allowed_sev_str}\n"
            f"- action MUST be one of: {allowed_actions_str}\n"
            "- diagnosis MUST be a concise 1-sentence technical explanation.\n"
            "Never suggest shell commands or actions outside the allowed list.\n"
            f"Log event: {json.dumps(log_entry, ensure_ascii=True)}"
        )

    def _call_gemini(self, log_entry: dict[str, Any]) -> str:
        client = self._get_client()
        if client is None:
            raise RuntimeError("Gemini client unavailable (missing GOOGLE_API_KEY or google-genai)")

        config: Any = {"temperature": 0.1, "response_mime_type": "application/json"}
        try:
            from google.genai import types

            config = types.GenerateContentConfig(
                temperature=0.1,
                response_mime_type="application/json",
            )
        except ImportError:
            pass

        response = client.models.generate_content(
            model=self.model,
            contents=self._build_prompt(log_entry),
            config=config,
        )
        return str(getattr(response, "text", "") or "")

    def analyze(self, log_entry: dict[str, Any]) -> AnalysisResult:
        """Analyze a log event; never raises on LLM quota, network, or parsing failures."""
        if self.ai_mode == "mock":
            return deterministic_analyze(log_entry)

        if self.ai_mode == "decision2":
            from decision_router import DecisionPolicyRouter

            router = DecisionPolicyRouter(api_key=self.api_key, client=self._client)
            return router.route(log_entry).result

        if self.ai_mode == "auto" and not self.api_key and self._client is None:
            return deterministic_analyze(log_entry)

        try:
            raw_text = self._call_gemini(log_entry)
            return parse_analysis_response(raw_text, source="gemini")
        except Exception as exc:
            LOGGER.warning(
                "Gemini analysis unavailable or invalid (%s); falling back to deterministic rules",
                exc,
            )
            return deterministic_analyze(log_entry)
