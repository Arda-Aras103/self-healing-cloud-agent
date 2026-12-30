"""Tests for AutoRemediationPolicy retry budgets and GitOps PR draft escalation."""
from __future__ import annotations

import subprocess
from pathlib import Path

from remediator import AutoRemediationPolicy, SafeRemediator


def _ok_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")


def _make_remediator(tmp_path: Path, *, max_retries: int = 2, cooldown: int = 900, clock=None) -> SafeRemediator:
    pb_dir = tmp_path / "playbooks"
    pb_dir.mkdir(exist_ok=True)
    (pb_dir / "restart_service.yml").write_text("---\n- hosts: localhost\n", encoding="utf-8")
    inv = tmp_path / "inventory.ini"
    inv.write_text("localhost ansible_connection=local\n", encoding="utf-8")
    return SafeRemediator(
        playbooks_dir=pb_dir,
        inventory_path=inv,
        dry_run=True,
        runner=_ok_runner,
        policy=AutoRemediationPolicy(max_retries=max_retries, cooldown_seconds=cooldown),
        clock=clock,
    )


def test_retry_budget_escalates_with_gitops_pr_draft(tmp_path: Path):
    now = [1000.0]
    rem = _make_remediator(tmp_path, max_retries=2, cooldown=600, clock=lambda: now[0])

    r1 = rem.remediate(action="restart_service", service="payments-api", environment="staging")
    r2 = rem.remediate(action="restart_service", service="payments-api", environment="staging")
    r3 = rem.remediate(action="restart_service", service="payments-api", environment="staging")

    assert r1.status == "dry_run"
    assert r2.status == "dry_run"
    assert r3.status == "max_retries_exceeded"
    assert r3.action == "escalate_human"
    assert r3.gitops_pr_draft is not None
    assert "payments-api" in r3.gitops_pr_draft.branch
    assert "aiops.opsguard.io/proposed-action" in r3.gitops_pr_draft.patch_yaml

    # After cooldown expires, budget resets
    now[0] += 601.0
    r4 = rem.remediate(action="restart_service", service="payments-api", environment="staging")
    assert r4.status == "dry_run"


def test_prod_guardrail_attaches_gitops_pr_draft(tmp_path: Path):
    rem = _make_remediator(tmp_path)
    res = rem.remediate(action="restart_service", service="checkout", environment="prod")
    assert res.status == "blocked_prod"
    assert res.gitops_pr_draft is not None
    assert "checkout" in res.gitops_pr_draft.title
