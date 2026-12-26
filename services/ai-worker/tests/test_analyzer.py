"""Unit tests for analyzer.py (Gemini JSON parsing and deterministic fallback)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from analyzer import (
    LogAnalyzer,
    deterministic_analyze,
    parse_analysis_response,
)


class _StubModels:
    def __init__(self, *, text: str = "", exc: Exception | None = None) -> None:
        self._text = text
        self._exc = exc

    def generate_content(self, **_kwargs):
        if self._exc is not None:
            raise self._exc
        return SimpleNamespace(text=self._text)


class _StubGenAIClient:
    def __init__(self, *, text: str = "", exc: Exception | None = None) -> None:
        self.models = _StubModels(text=text, exc=exc)


def test_parse_valid_json() -> None:
    raw = '{"severity": "HIGH", "action": "cleanup_disk", "diagnosis": "Root volume above 95% usage."}'
    res = parse_analysis_response(raw, source="gemini")
    assert res.severity == "HIGH"
    assert res.action == "cleanup_disk"
    assert "95%" in res.diagnosis
    assert res.source == "gemini"


def test_parse_markdown_fenced_json() -> None:
    raw = """```json
    {
      "severity": "critical",
      "action": "check_db_connections",
      "diagnosis": "Database deadlock exhausted worker pool."
    }
    ```"""
    res = parse_analysis_response(raw, source="gemini")
    assert res.severity == "CRITICAL"
    assert res.action == "check_db_connections"
    assert res.source == "gemini"


@pytest.mark.parametrize(
    "bad_output",
    [
        "",
        "not json at all",
        '["list", "not", "object"]',
        '{"severity": "EXTREME", "action": "restart_service", "diagnosis": "bad sev"}',
        '{"severity": "HIGH", "action": "rm -rf /", "diagnosis": "shell injection"}',
        '{"severity": "HIGH", "action": "restart_service", "diagnosis": ""}',
    ],
)
def test_parse_rejects_malformed_or_disallowed_output(bad_output: str) -> None:
    with pytest.raises(ValueError):
        parse_analysis_response(bad_output)


def test_analyzer_uses_gemini_when_available() -> None:
    client = _StubGenAIClient(
        text='{"severity":"HIGH","action":"clear_cache","diagnosis":"Heap memory saturation detected."}'
    )
    analyzer = LogAnalyzer(api_key="dummy-key", ai_mode="auto", genai_client=client)
    res = analyzer.analyze(
        {"service": "search-cache", "environment": "staging", "level": "ERROR", "message": "heap 95%"}
    )
    assert res.source == "gemini"
    assert res.action == "clear_cache"
    assert res.severity == "HIGH"


def test_analyzer_falls_back_on_malformed_llm_output() -> None:
    client = _StubGenAIClient(text="Sorry, I cannot comply with that request.")
    analyzer = LogAnalyzer(api_key="dummy-key", ai_mode="gemini", genai_client=client)
    res = analyzer.analyze(
        {"service": "media-ingestor", "environment": "dev", "level": "ERROR", "message": "Disk usage at 99%"}
    )
    assert res.source == "rule_fallback"
    assert res.action == "cleanup_disk"
    assert res.severity == "HIGH"


def test_analyzer_falls_back_on_429_quota_error() -> None:
    client = _StubGenAIClient(exc=RuntimeError("429 RESOURCE_EXHAUSTED"))
    analyzer = LogAnalyzer(api_key="dummy-key", ai_mode="auto", genai_client=client)
    res = analyzer.analyze(
        {
            "service": "billing-worker",
            "environment": "staging",
            "level": "CRITICAL",
            "message": "PostgreSQL database deadlock occurred",
        }
    )
    assert res.source == "rule_fallback"
    assert res.action == "check_db_connections"
    assert res.severity == "CRITICAL"


def test_analyzer_mock_mode_never_requires_api_key() -> None:
    analyzer = LogAnalyzer(api_key="", ai_mode="mock")
    res = analyzer.analyze(
        {"service": "checkout", "environment": "dev", "level": "INFO", "message": "Health check passed"}
    )
    assert res.source == "rule_fallback"
    assert res.severity == "LOW"
    assert res.action == "no_action"


@pytest.mark.parametrize(
    ("level", "message", "expected_severity", "expected_action"),
    [
        ("ERROR", "Disk usage at 96% on /var/log", "HIGH", "cleanup_disk"),
        ("ERROR", "Memory leak detected in pod", "HIGH", "clear_cache"),
        ("CRITICAL", "Database deadlock on ledger table", "CRITICAL", "check_db_connections"),
        ("ERROR", "Upstream connection refused on port 8443", "HIGH", "restart_service"),
        ("CRITICAL", "Unauthorized admin token signature failure", "CRITICAL", "escalate_human"),
        ("WARNING", "Slow query took 1450ms", "MEDIUM", "no_action"),
        ("INFO", "Routine health probe ok", "LOW", "no_action"),
    ],
)
def test_deterministic_rules_matrix(
    level: str, message: str, expected_severity: str, expected_action: str
) -> None:
    res = deterministic_analyze(
        {"service": "svc-a", "environment": "dev", "level": level, "message": message}
    )
    assert res.severity == expected_severity
    assert res.action == expected_action
    assert res.source == "rule_fallback"
