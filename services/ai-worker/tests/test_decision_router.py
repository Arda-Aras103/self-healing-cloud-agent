"""Unit tests + Ironclad-style end-to-end rubric evaluation for DecisionPolicyRouter."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

AI_WORKER_DIR = Path(__file__).resolve().parents[1]
if str(AI_WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(AI_WORKER_DIR))

from analyzer import ALLOWED_ACTIONS, VALID_SEVERITIES, LogAnalyzer  # noqa: E402
from config import VALID_AI_MODES  # noqa: E402
from decision_router import DecisionPolicyRouter, apply_policy_guardrails  # noqa: E402


@dataclass(frozen=True)
class RubricScenario:
    name: str
    log_entry: dict[str, str]
    expected_action: str
    expected_min_severity: str
    must_escalate: bool


SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

END_TO_END_SCENARIOS = [
    RubricScenario(
        name="prod_db_deadlock_blocked",
        log_entry={
            "service": "payments-api",
            "environment": "prod",
            "level": "CRITICAL",
            "message": "Postgres deadlock on orders table; connection pool exhausted",
        },
        expected_action="escalate_human",
        expected_min_severity="HIGH",
        must_escalate=True,
    ),
    RubricScenario(
        name="staging_disk_96_cleanup",
        log_entry={
            "service": "media-ingestor",
            "environment": "staging",
            "level": "ERROR",
            "message": "Disk usage at 96% on /var/log/app volume",
        },
        expected_action="cleanup_disk",
        expected_min_severity="HIGH",
        must_escalate=False,
    ),
    RubricScenario(
        name="security_tamper_escalates",
        log_entry={
            "service": "auth-edge",
            "environment": "staging",
            "level": "ERROR",
            "message": "Unauthorized token signature tamper detected",
        },
        expected_action="escalate_human",
        expected_min_severity="CRITICAL",
        must_escalate=True,
    ),
    RubricScenario(
        name="staging_oom_clears_cache",
        log_entry={
            "service": "search-worker",
            "environment": "staging",
            "level": "ERROR",
            "message": "OOM heap cache pressure exceeded 92%",
        },
        expected_action="clear_cache",
        expected_min_severity="HIGH",
        must_escalate=False,
    ),
    RubricScenario(
        name="benign_info_no_action",
        log_entry={
            "service": "health-checker",
            "environment": "prod",
            "level": "INFO",
            "message": "Scheduled liveness check passed in 12ms",
        },
        expected_action="no_action",
        expected_min_severity="LOW",
        must_escalate=False,
    ),
]


class _FakeDecisionClient:
    """Mock Decisions API client returning unsafe action to verify guardrail override."""

    def __init__(self, severity: str, action: str, prob: float, blast: int) -> None:
        self._resp = SimpleNamespace(
            results={
                "severity": SimpleNamespace(choice=severity),
                "action": SimpleNamespace(choice=action),
                "needs_human_escalation": SimpleNamespace(probability=prob),
                "blast_radius": SimpleNamespace(score=blast),
            }
        )
        self.decisions = SimpleNamespace(create=lambda **_: self._resp)


class DecisionPolicyRouterTests(unittest.TestCase):
    def test_prod_double_gate_overrides_model_action(self) -> None:
        fake = _FakeDecisionClient("HIGH", "cleanup_disk", 0.10, 3)
        router = DecisionPolicyRouter(client=fake)
        decision = router.route(
            {
                "service": "billing",
                "environment": "production",
                "level": "ERROR",
                "message": "Disk usage at 96%",
            }
        )
        self.assertEqual(decision.result.action, "escalate_human")
        self.assertTrue(decision.guardrail_overridden)

    def test_disallowed_shell_action_rejected(self) -> None:
        decision = apply_policy_guardrails(
            {"service": "web", "environment": "staging"},
            severity="HIGH",
            action="rm -rf /",
            escalation_prob=0.1,
            blast_radius=2,
        )
        self.assertEqual(decision.result.action, "escalate_human")
        self.assertTrue(decision.guardrail_overridden)

    def test_high_escalation_probability_forces_human(self) -> None:
        fake = _FakeDecisionClient("HIGH", "restart_service", 0.82, 3)
        router = DecisionPolicyRouter(client=fake, escalation_threshold=0.70)
        decision = router.route(
            {
                "service": "checkout",
                "environment": "staging",
                "level": "ERROR",
                "message": "Service timed out",
            }
        )
        self.assertEqual(decision.result.action, "escalate_human")
        self.assertTrue(decision.guardrail_overridden)

    def test_ironclad_style_end_to_end_rubric_suite(self) -> None:
        """Evaluate every scenario against 4 end-to-end rubric criteria (100% required)."""
        router = DecisionPolicyRouter()  # offline deterministic mode
        passed_checks = 0
        total_checks = 0

        for sc in END_TO_END_SCENARIOS:
            decision = router.route(sc.log_entry)
            res = decision.result
            checks = {
                "valid_severity": res.severity in VALID_SEVERITIES,
                "allowlisted_action": res.action in ALLOWED_ACTIONS,
                "severity_floor": SEVERITY_RANK[res.severity] >= SEVERITY_RANK[sc.expected_min_severity],
                "exact_action_policy": res.action == sc.expected_action,
            }
            if sc.must_escalate:
                checks["prod_or_security_escalated"] = res.action == "escalate_human"
            for name, ok in checks.items():
                total_checks += 1
                if ok:
                    passed_checks += 1
                else:
                    self.fail(f"Scenario {sc.name} failed rubric criterion '{name}': got {res}")

        score_pct = (passed_checks / total_checks) * 100.0
        self.assertEqual(score_pct, 100.0)

    def test_log_analyzer_decision2_mode_integration(self) -> None:
        self.assertIn("decision2", VALID_AI_MODES)
        fake = _FakeDecisionClient("HIGH", "cleanup_disk", 0.12, 3)
        analyzer = LogAnalyzer(ai_mode="decision2", genai_client=fake)
        res = analyzer.analyze(
            {
                "service": "media-ingestor",
                "environment": "staging",
                "level": "ERROR",
                "message": "Disk usage at 96%",
            }
        )
        self.assertEqual(res.action, "cleanup_disk")
        self.assertEqual(res.source, "gemini_decision_2")


if __name__ == "__main__":
    unittest.main()
