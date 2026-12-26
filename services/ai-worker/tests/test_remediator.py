"""Unit tests for remediator.py (allowlist, prod guardrail, and dry-run --check)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from remediator import PLAYBOOK_ALLOWLIST, SafeRemediator

REPO_ROOT = Path(__file__).resolve().parents[3]
PLAYBOOKS_DIR = REPO_ROOT / "ansible" / "playbooks"
INVENTORY_PATH = REPO_ROOT / "ansible" / "inventory.ini"


class _RecordingRunner:
    def __init__(self, returncode: int = 0, stdout: str = "PLAY RECAP ok=1", stderr: str = "") -> None:
        self.commands: list[list[str]] = []
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr

    def __call__(self, cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        self.commands.append(cmd)
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=self.stderr,
        )


@pytest.mark.parametrize("action", sorted(PLAYBOOK_ALLOWLIST.keys()))
def test_allowlisted_actions_pass_check_flag_in_dry_run_default(action: str) -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        runner=runner,
    )
    assert remediator.dry_run is True

    result = remediator.remediate(action=action, service="auth-api", environment="staging")
    assert result.status == "dry_run"
    assert result.executed is False
    assert result.dry_run is True
    assert len(runner.commands) == 1

    cmd = runner.commands[0]
    assert cmd[0] == "ansible-playbook"
    assert "--check" in cmd
    assert str((PLAYBOOKS_DIR / PLAYBOOK_ALLOWLIST[action]).resolve()) in cmd
    assert "target_service=auth-api" in cmd
    assert "target_env=staging" in cmd


def test_non_prod_execution_when_dry_run_disabled() -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        dry_run=False,
        runner=runner,
    )

    result = remediator.remediate(
        action="restart_service", service="checkout-service", environment="dev"
    )
    assert result.status == "executed"
    assert result.executed is True
    assert result.dry_run is False
    assert len(runner.commands) == 1
    assert "--check" not in runner.commands[0]


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("prod_env", ["prod", "PROD", "production"])
def test_prod_guardrail_always_blocks_mutation_and_escalates(
    dry_run: bool, prod_env: str
) -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        dry_run=dry_run,
        runner=runner,
    )

    result = remediator.remediate(
        action="restart_service", service="payments-gateway", environment=prod_env
    )
    assert result.status == "blocked_prod"
    assert result.action == "escalate_human"
    assert result.executed is False
    assert runner.commands == []


def test_second_gate_internal_run_playbook_blocks_prod() -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        dry_run=False,
        runner=runner,
    )
    with pytest.raises(PermissionError):
        remediator._run_playbook("restart_service", "payments-gateway", "prod")
    assert runner.commands == []


@pytest.mark.parametrize(
    "unknown_action",
    [
        "rm -rf /",
        "restart_service; id",
        "shell_exec",
        "../etc/passwd",
        "",
    ],
)
def test_unknown_action_rejected_without_subprocess(unknown_action: str) -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        dry_run=False,
        runner=runner,
    )

    result = remediator.remediate(
        action=unknown_action, service="auth-api", environment="dev"
    )
    assert result.status == "rejected_unknown_action"
    assert result.action == "escalate_human"
    assert result.executed is False
    assert runner.commands == []


def test_unsafe_service_identifier_rejected() -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        dry_run=True,
        runner=runner,
    )

    result = remediator.remediate(
        action="restart_service", service="auth-api; rm -rf /", environment="dev"
    )
    assert result.status == "failed"
    assert result.executed is False
    assert runner.commands == []


def test_non_execution_actions_skip_ansible() -> None:
    runner = _RecordingRunner()
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        runner=runner,
    )

    no_act = remediator.remediate(action="no_action", service="api", environment="dev")
    assert no_act.status == "no_action"
    assert no_act.executed is False

    esc = remediator.remediate(action="escalate_human", service="api", environment="dev")
    assert esc.status == "escalated"
    assert esc.executed is False
    assert runner.commands == []
