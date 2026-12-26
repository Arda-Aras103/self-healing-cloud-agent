"""Offline unit tests for db.py incident ledger and worker pipeline."""

from __future__ import annotations

import subprocess
from pathlib import Path

from analyzer import LogAnalyzer
from db import IncidentRecord, SQLiteIncidentRepository, create_repository
from remediator import SafeRemediator
from worker import process_log_event

REPO_ROOT = Path(__file__).resolve().parents[3]
PLAYBOOKS_DIR = REPO_ROOT / "ansible" / "playbooks"
INVENTORY_PATH = REPO_ROOT / "ansible" / "inventory.ini"


def test_sqlite_repository_round_trip() -> None:
    repo = SQLiteIncidentRepository(":memory:")
    try:
        first_id = repo.save_incident(
            IncidentRecord(
                service="auth-api",
                environment="staging",
                level="ERROR",
                severity="HIGH",
                original_log="Connection refused on port 8443",
                diagnosis="Service availability failure.",
                action="restart_service",
                remediation_status="dry_run",
                dry_run=True,
            )
        )
        second_id = repo.save_incident(
            IncidentRecord(
                service="billing-worker",
                environment="prod",
                level="CRITICAL",
                severity="CRITICAL",
                original_log="Database deadlock",
                diagnosis="Lock contention on ledger.",
                action="escalate_human",
                remediation_status="blocked_prod",
                dry_run=False,
            )
        )

        assert second_id > first_id

        fetched = repo.get_by_id(first_id)
        assert fetched is not None
        assert fetched.service == "auth-api"
        assert fetched.dry_run is True
        assert fetched.remediation_status == "dry_run"

        recent = repo.list_recent(limit=10)
        assert len(recent) == 2
        assert recent[0].id == second_id
        assert recent[0].dry_run is False
        assert recent[1].id == first_id
    finally:
        repo.close()


def test_create_repository_offline_defaults() -> None:
    repo = create_repository("")
    assert isinstance(repo, SQLiteIncidentRepository)
    repo.close()


def test_end_to_end_process_log_event_offline() -> None:
    def fake_runner(cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr="")

    analyzer = LogAnalyzer(ai_mode="mock")
    remediator = SafeRemediator(
        playbooks_dir=PLAYBOOKS_DIR,
        inventory_path=INVENTORY_PATH,
        dry_run=True,
        runner=fake_runner,
    )
    repo = SQLiteIncidentRepository(":memory:")

    try:
        dev_incident = process_log_event(
            {
                "service": "media-ingestor",
                "environment": "dev",
                "level": "ERROR",
                "message": "Disk usage at 96% on /var/log",
            },
            analyzer=analyzer,
            remediator=remediator,
            repository=repo,
        )
        assert dev_incident["severity"] == "HIGH"
        assert dev_incident["action"] == "cleanup_disk"
        assert dev_incident["remediation_status"] == "dry_run"
        assert dev_incident["dry_run"] is True

        prod_incident = process_log_event(
            {
                "service": "media-ingestor",
                "environment": "prod",
                "level": "ERROR",
                "message": "Disk usage at 96% on /var/log",
            },
            analyzer=analyzer,
            remediator=remediator,
            repository=repo,
        )
        assert prod_incident["action"] == "escalate_human"
        assert prod_incident["remediation_status"] == "blocked_prod"

        stored = repo.list_recent(limit=5)
        assert len(stored) == 2
        assert stored[0].environment == "prod"
        assert stored[0].remediation_status == "blocked_prod"
        assert stored[1].environment == "dev"
        assert stored[1].remediation_status == "dry_run"
    finally:
        repo.close()
