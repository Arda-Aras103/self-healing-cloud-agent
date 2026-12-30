"""Safe allowlisted Ansible remediation executor with prod and dry-run guardrails."""

from __future__ import annotations

import logging
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

LOGGER = logging.getLogger(__name__)

PLAYBOOK_ALLOWLIST: dict[str, str] = {
    "restart_service": "restart_service.yml",
    "clear_cache": "clear_cache.yml",
    "cleanup_disk": "cleanup_disk.yml",
    "check_db_connections": "check_db_connections.yml",
}
NON_EXECUTION_ACTIONS: frozenset[str] = frozenset({"escalate_human", "no_action"})
ALLOWED_ACTIONS: frozenset[str] = frozenset(PLAYBOOK_ALLOWLIST.keys()) | NON_EXECUTION_ACTIONS
PROTECTED_ENVIRONMENTS: frozenset[str] = frozenset({"prod", "production"})

_SAFE_IDENT_RE = re.compile(r"^[a-zA-Z0-9._-]+$")

CommandRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def _default_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


@dataclass(frozen=True)
class AutoRemediationPolicy:
    """Bounded retry & GitOps escalation policy to prevent infinite remediation loops."""

    max_retries: int = 2
    cooldown_seconds: int = 900
    gitops_repo: str = "Arda-Aras103/self-healing-cloud-agent"
    gitops_base_branch: str = "main"


@dataclass(frozen=True)
class GitOpsPRDraft:
    branch: str
    base: str
    title: str
    body: str
    patch_yaml: str


@dataclass(frozen=True)
class RemediationResult:
    action: str
    status: str  # dry_run | executed | blocked_prod | max_retries_exceeded | escalated | no_action | rejected_unknown_action | failed
    executed: bool
    dry_run: bool
    command: tuple[str, ...]
    output: str
    gitops_pr_draft: GitOpsPRDraft | None = None


def build_gitops_pr_draft(
    *,
    service: str,
    environment: str,
    action: str,
    reason: str,
    policy: AutoRemediationPolicy,
) -> GitOpsPRDraft:
    """Create a declarative Argo CD / Kustomize PR draft instead of imperative mutation."""
    safe_svc = re.sub(r"[^a-zA-Z0-9-]", "-", service).strip("-") or "service"
    branch = f"gitops/remediate-{environment}-{safe_svc}-{action}"
    patch_yaml = (
        f"apiVersion: apps/v1\n"
        f"kind: Deployment\n"
        f"metadata:\n"
        f"  name: {safe_svc}\n"
        f"  annotations:\n"
        f"    aiops.opsguard.io/proposed-action: \"{action}\"\n"
        f"    aiops.opsguard.io/environment: \"{environment}\"\n"
    )
    title = f"fix(gitops): remediate {service} ({environment}) via {action}"
    body = (
        f"## Automated AIOps GitOps Proposal (Dry-Run)\n"
        f"- **Target:** `{service}` in `{environment}`\n"
        f"- **Recommended Action:** `{action}`\n"
        f"- **Trigger:** {reason}\n"
        f"- **Policy:** `max_retries={policy.max_retries}`, `cooldown={policy.cooldown_seconds}s`\n"
    )
    return GitOpsPRDraft(
        branch=branch,
        base=policy.gitops_base_branch,
        title=title,
        body=body,
        patch_yaml=patch_yaml,
    )


class SafeRemediator:
    """Executes only allowlisted Ansible playbooks with dry-run, retry-budget, and prod guardrails."""

    def __init__(
        self,
        *,
        playbooks_dir: Path,
        inventory_path: Path,
        dry_run: bool = True,
        timeout_seconds: int = 60,
        runner: CommandRunner | None = None,
        policy: AutoRemediationPolicy | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.playbooks_dir = Path(playbooks_dir).resolve()
        self.inventory_path = Path(inventory_path).resolve()
        self.dry_run = bool(dry_run)
        self.timeout_seconds = max(5, int(timeout_seconds))
        self._runner = runner or _default_runner
        self.policy = policy or AutoRemediationPolicy()
        self._clock = clock or time.monotonic
        self._attempt_history: dict[tuple[str, str, str], list[float]] = {}

    def remediate(self, *, action: str, service: str, environment: str) -> RemediationResult:
        """Apply policy gates and optionally execute a vetted Ansible playbook."""
        norm_action = str(action or "").strip().lower()
        norm_service = str(service or "").strip()
        norm_env = str(environment or "").strip().lower()

        if norm_action not in ALLOWED_ACTIONS:
            LOGGER.warning("Rejected unknown remediation action: %r", norm_action)
            return RemediationResult(
                action="escalate_human",
                status="rejected_unknown_action",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output=f"Action '{norm_action}' is not in the remediation allowlist.",
            )

        if norm_action == "no_action":
            return RemediationResult(
                action="no_action",
                status="no_action",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output="No automated remediation required.",
            )

        if norm_action == "escalate_human":
            return RemediationResult(
                action="escalate_human",
                status="escalated",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output="Incident escalated to human operator.",
            )

        # Gate 1: Policy-level production guardrail (blocks automated mutation regardless of dry_run).
        if norm_env in PROTECTED_ENVIRONMENTS:
            LOGGER.warning(
                "Blocked automated remediation action=%s on protected environment=%s for service=%s",
                norm_action,
                norm_env,
                norm_service,
            )
            draft = build_gitops_pr_draft(
                service=norm_service or "unknown",
                environment=norm_env,
                action=norm_action,
                reason="Protected environment requires declarative GitOps PR review.",
                policy=self.policy,
            )
            return RemediationResult(
                action="escalate_human",
                status="blocked_prod",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output=(
                    f"Automated remediation '{norm_action}' is blocked for protected "
                    f"environment '{norm_env}'; escalated to human operator with GitOps PR draft."
                ),
                gitops_pr_draft=draft,
            )

        if not _SAFE_IDENT_RE.match(norm_service) or not _SAFE_IDENT_RE.match(norm_env):
            LOGGER.warning(
                "Rejected unsafe target identifiers service=%r env=%r",
                norm_service,
                norm_env,
            )
            return RemediationResult(
                action="escalate_human",
                status="failed",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output="Unsafe characters in service or environment identifier.",
            )

        # Gate 1b: Bounded retry budget per (service, env, action) within cooldown window.
        now = self._clock()
        key = (norm_service, norm_env, norm_action)
        recent = [
            ts
            for ts in self._attempt_history.get(key, [])
            if (now - ts) < self.policy.cooldown_seconds
        ]
        if len(recent) >= self.policy.max_retries:
            self._attempt_history[key] = recent
            draft = build_gitops_pr_draft(
                service=norm_service,
                environment=norm_env,
                action=norm_action,
                reason=f"Retry budget exhausted ({len(recent)}/{self.policy.max_retries} within {self.policy.cooldown_seconds}s).",
                policy=self.policy,
            )
            return RemediationResult(
                action="escalate_human",
                status="max_retries_exceeded",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output=(
                    f"Retry budget exceeded ({len(recent)}/{self.policy.max_retries}) for "
                    f"{norm_service} ({norm_env}); escalated with GitOps PR draft."
                ),
                gitops_pr_draft=draft,
            )
        recent.append(now)
        self._attempt_history[key] = recent

        return self._run_playbook(norm_action, norm_service, norm_env)

    def _run_playbook(
        self, action: str, service: str, environment: str
    ) -> RemediationResult:
        # Gate 2: Execution-level defense-in-depth guardrail.
        if environment.lower() in PROTECTED_ENVIRONMENTS:
            raise PermissionError(
                f"Execution guard refused automated playbook run on environment '{environment}'"
            )
        if action not in PLAYBOOK_ALLOWLIST:
            raise ValueError(f"Execution guard refused non-allowlisted action '{action}'")

        playbook_path = (self.playbooks_dir / PLAYBOOK_ALLOWLIST[action]).resolve()
        if playbook_path.parent != self.playbooks_dir or not playbook_path.is_file():
            return RemediationResult(
                action=action,
                status="failed",
                executed=False,
                dry_run=self.dry_run,
                command=(),
                output=f"Allowlisted playbook not found: {playbook_path}",
            )

        cmd: list[str] = [
            "ansible-playbook",
            "-i",
            str(self.inventory_path),
            str(playbook_path),
            "-e",
            f"target_service={service}",
            "-e",
            f"target_env={environment}",
        ]
        if self.dry_run:
            cmd.append("--check")

        try:
            proc = self._runner(cmd, self.timeout_seconds)
        except FileNotFoundError:
            LOGGER.error("ansible-playbook binary not found in PATH")
            return RemediationResult(
                action=action,
                status="failed",
                executed=False,
                dry_run=self.dry_run,
                command=tuple(cmd),
                output="ansible-playbook executable not found in PATH.",
            )
        except subprocess.TimeoutExpired:
            LOGGER.error("ansible-playbook timed out after %ds", self.timeout_seconds)
            return RemediationResult(
                action=action,
                status="failed",
                executed=False,
                dry_run=self.dry_run,
                command=tuple(cmd),
                output=f"ansible-playbook timed out after {self.timeout_seconds}s.",
            )

        combined_output = "\n".join(
            part for part in (proc.stdout.strip(), proc.stderr.strip()) if part
        )
        if proc.returncode != 0:
            LOGGER.error(
                "ansible-playbook failed action=%s rc=%d", action, proc.returncode
            )
            return RemediationResult(
                action=action,
                status="failed",
                executed=False,
                dry_run=self.dry_run,
                command=tuple(cmd),
                output=combined_output or f"ansible-playbook exited with code {proc.returncode}",
            )

        status = "dry_run" if self.dry_run else "executed"
        return RemediationResult(
            action=action,
            status=status,
            executed=not self.dry_run,
            dry_run=self.dry_run,
            command=tuple(cmd),
            output=combined_output or f"Playbook completed ({status}).",
        )
