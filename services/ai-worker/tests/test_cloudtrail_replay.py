"""Replay tests verifying deterministic_analyze against flaws.cloud-style AWS CloudTrail records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from analyzer import deterministic_analyze

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "flaws_cloudtrail_sample.json"


def cloudtrail_record_to_log_entry(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize a standard AWS CloudTrail record into the ai-worker log schema."""
    event_source = str(record.get("eventSource", "aws")).split(".", 1)[0]
    event_name = str(record.get("eventName", "UnknownEvent"))
    error_code = str(record.get("errorCode", "")).strip()
    error_msg = str(record.get("errorMessage", "")).strip()

    if error_code or error_msg:
        level = "ERROR"
        message = f"{event_name} failed ({error_code}): {error_msg}".strip()
    else:
        level = "INFO"
        message = f"{event_name} succeeded"

    return {
        "service": f"aws-{event_source}",
        "environment": str(record.get("awsRegion", "us-east-1")),
        "level": level,
        "message": message,
    }


def test_flaws_cloudtrail_replay_classifies_security_db_and_benign_events() -> None:
    payload = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    records = payload["Records"]
    assert len(records) == 4

    results = [deterministic_analyze(cloudtrail_record_to_log_entry(r)) for r in records]

    # 1 & 2: UnauthorizedOperation / AccessDenied -> CRITICAL + escalate_human
    assert results[0].severity == "CRITICAL"
    assert results[0].action == "escalate_human"
    assert results[1].severity == "CRITICAL"
    assert results[1].action == "escalate_human"

    # 3: Benign GetCallerIdentity -> LOW + no_action
    assert results[2].severity == "LOW"
    assert results[2].action == "no_action"

    # 4: RDS DB timeout -> HIGH + check_db_connections
    assert results[3].severity == "HIGH"
    assert results[3].action == "check_db_connections"
