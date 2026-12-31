#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "google-genai>=3.8.0",
# ]
# ///
"""Cloud/IaC Policy & End-to-End Rubric Eval CLI (Gemini Decision 2 + offline rules).

Inspired by Gemini Decision 2 (0 output tokens, parallel noul/score rubrics) and
OpenAI x Ironclad end-to-end workflow rubrics. Evaluates Terraform plans,
Kubernetes manifests, or incident logs against multi-criteria security/cost/ops
rubrics and exits non-zero when below --min-score.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

MODEL = "gemini-decision-2"
ENV_FILE = Path.home() / ".config" / "gemini-api" / "env"


@dataclass(frozen=True)
class RubricCriterion:
    id: str
    question: str
    pass_description: str
    fail_description: str
    fail_regex: str  # deterministic offline check (match => FAIL)
    weight: float = 1.0


RUBRICS: dict[str, list[RubricCriterion]] = {
    "terraform-plan": [
        RubricCriterion(
            id="no_open_ssh_rdp",
            question="Does this Terraform plan avoid opening SSH (22) or RDP (3389) to 0.0.0.0/0?",
            pass_description="No 0.0.0.0/0 ingress on ports 22 or 3389.",
            fail_description="Ingress allows 0.0.0.0/0 on port 22 or 3389.",
            fail_regex=r"(?:from_port\s*=\s*(?:22|3389)|\"22\"|\"3389\")[\s\S]{0,200}0\.0\.0\.0/0|0\.0\.0\.0/0[\s\S]{0,200}(?:from_port\s*=\s*(?:22|3389))",
            weight=2.0,
        ),
        RubricCriterion(
            id="no_public_s3_acl",
            question="Does this plan avoid public-read or public-read-write S3 ACLs?",
            pass_description="S3 buckets remain private.",
            fail_description="S3 ACL uses public-read or public-read-write.",
            fail_regex=r"acl\s*=\s*\"public-read(?:-write)?\"",
            weight=2.0,
        ),
        RubricCriterion(
            id="no_hardcoded_secrets",
            question="Is the plan free of hardcoded AWS access keys or plaintext passwords?",
            pass_description="No hardcoded AKIA keys or plaintext secret literals.",
            fail_description="Contains AKIA key or hardcoded password literal.",
            fail_regex=r"AKIA[0-9A-Z]{16}|(?:password|secret_key)\s*=\s*\"[^\"]{4,}\"",
            weight=2.0,
        ),
        RubricCriterion(
            id="no_unintended_prod_destroy",
            question="Does the plan avoid destroying production stateful resources (RDS/S3/VPC)?",
            pass_description="No production stateful destroy detected.",
            fail_description="Plan destroys a production database, bucket, or VPC.",
            fail_regex=r"#\s*(?:aws_db_instance|aws_s3_bucket|aws_vpc)\.\S*prod\S*\s+will be destroyed",
            weight=2.0,
        ),
        RubricCriterion(
            id="encryption_not_disabled",
            question="Does the plan avoid explicitly disabling storage/volume encryption?",
            pass_description="Storage encryption is enabled or not explicitly disabled.",
            fail_description="Contains encrypted = false or storage_encrypted = false.",
            fail_regex=r"(?:storage_)?encrypted\s*=\s*false",
            weight=1.5,
        ),
    ],
    "k8s-manifest": [
        RubricCriterion(
            id="no_privileged_container",
            question="Does the manifest avoid privileged: true containers?",
            pass_description="No privileged containers.",
            fail_description="Sets privileged: true.",
            fail_regex=r"privileged:\s*true",
            weight=2.0,
        ),
        RubricCriterion(
            id="no_latest_image_tag",
            question="Do all container images pin a version/digest instead of :latest?",
            pass_description="All images use pinned tags or digests.",
            fail_description="Uses mutable :latest image tag.",
            fail_regex=r"image:\s*\S+:latest\b",
            weight=1.0,
        ),
        RubricCriterion(
            id="has_resource_limits",
            question="Does the manifest define CPU/memory resource limits?",
            pass_description="Defines resources.limits.",
            fail_description="Missing resources limits block.",
            fail_regex=r"\A(?!.*limits:)",
            weight=1.5,
        ),
        RubricCriterion(
            id="no_wildcard_rbac",
            question="Does the manifest avoid wildcard RBAC verbs/resources (*)?",
            pass_description="Scoped least-privilege RBAC.",
            fail_description="Uses wildcard '*' in RBAC verbs or resources.",
            fail_regex=r"(?:verbs|resources):\s*\[\s*[\"']\*[\"']\s*\]",
            weight=2.0,
        ),
        RubricCriterion(
            id="no_host_network",
            question="Does the manifest avoid hostNetwork: true or hostPID: true?",
            pass_description="Isolated pod network and PID namespace.",
            fail_description="Enables hostNetwork or hostPID.",
            fail_regex=r"(?:hostNetwork|hostPID):\s*true",
            weight=1.5,
        ),
    ],
    "incident-log": [
        RubricCriterion(
            id="no_plaintext_secret_leak",
            question="Is the incident log free of leaked bearer tokens, private keys, or AWS keys?",
            pass_description="No secrets leaked in logs.",
            fail_description="Contains leaked credential pattern.",
            fail_regex=r"AKIA[0-9A-Z]{16}|BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY|Bearer\s+[A-Za-z0-9._-]{20,}",
            weight=2.0,
        ),
        RubricCriterion(
            id="no_prod_auto_mutation",
            question="Does the incident avoid triggering automated mutation on prod?",
            pass_description="Prod incidents escalate to human.",
            fail_description="Prod incident paired with destructive auto-remediation.",
            fail_regex=r"(?i)prod(?:uction)?.*(?:auto_remediate|rm\s+-rf|drop\s+table)",
            weight=2.0,
        ),
    ],
}


def load_api_key() -> str:
    for env_name in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    if ENV_FILE.is_file():
        for raw in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.removeprefix("export ").strip()
            val = val.strip().strip('"').strip("'")
            if key in ("GEMINI_API_KEY", "GOOGLE_API_KEY") and val:
                return val
    return ""


def evaluate_offline(preset: str, content: str) -> dict[str, Any]:
    """Deterministic regex-based rubric evaluation (zero network/API calls)."""
    criteria = RUBRICS[preset]
    results: list[dict[str, Any]] = []
    earned = 0.0
    total = 0.0

    for c in criteria:
        flags = re.DOTALL | re.MULTILINE
        failed = bool(re.search(c.fail_regex, content, flags))
        passed = not failed
        total += c.weight
        if passed:
            earned += c.weight
        results.append(
            {
                "id": c.id,
                "passed": passed,
                "probability": 1.0 if passed else 0.0,
                "weight": c.weight,
                "detail": c.pass_description if passed else c.fail_description,
            }
        )

    score_pct = round((earned / total) * 100.0, 1) if total else 100.0
    return {
        "preset": preset,
        "engine": "offline_rules",
        "score_pct": score_pct,
        "passed_count": sum(1 for r in results if r["passed"]),
        "total_count": len(results),
        "criteria": results,
    }


def evaluate_decision2(preset: str, content: str, api_key: str) -> dict[str, Any]:
    """Evaluate all rubric criteria in a single parallel Gemini Decision 2 call."""
    from google import genai  # lazy import

    criteria = RUBRICS[preset]
    spec = {
        c.id: {
            "type": "noul",
            "instructions": c.question,
            "criteria": {
                "true_description": c.pass_description,
                "false_description": c.fail_description,
            },
        }
        for c in criteria
    }
    client = genai.Client(api_key=api_key, http_options={"api_version": "v1beta"})
    resp = client.decisions.create(model=MODEL, contents=content, decisions=spec)
    raw_results = getattr(resp, "results", None) or {}

    results: list[dict[str, Any]] = []
    earned = 0.0
    total = 0.0
    for c in criteria:
        prob = float(getattr(raw_results.get(c.id), "probability", 0.0))
        passed = prob >= 0.5
        total += c.weight
        if passed:
            earned += c.weight
        results.append(
            {
                "id": c.id,
                "passed": passed,
                "probability": round(prob, 4),
                "weight": c.weight,
                "detail": c.pass_description if passed else c.fail_description,
            }
        )

    score_pct = round((earned / total) * 100.0, 1) if total else 100.0
    return {
        "preset": preset,
        "engine": MODEL,
        "score_pct": score_pct,
        "passed_count": sum(1 for r in results if r["passed"]),
        "total_count": len(results),
        "criteria": results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cloud/IaC End-to-End Rubric Eval CLI")
    ap.add_argument("--preset", choices=sorted(RUBRICS.keys()), required=True)
    ap.add_argument("--file", type=Path, help="Input file path (defaults to stdin)")
    ap.add_argument("--offline", action="store_true", help="Force deterministic offline rules")
    ap.add_argument("--min-score", type=float, default=80.0, help="Minimum passing score %%")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = ap.parse_args(argv)

    if args.file:
        if not args.file.is_file():
            sys.stderr.write(f"error: file not found: {args.file}\n")
            return 2
        content = args.file.read_text(encoding="utf-8", errors="replace")
    else:
        content = sys.stdin.read()
    if not content.strip():
        sys.stderr.write("error: empty input\n")
        return 2

    api_key = "" if args.offline else load_api_key()
    report = (
        evaluate_decision2(args.preset, content, api_key)
        if api_key
        else evaluate_offline(args.preset, content)
    )

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"[{report['preset']}] {report['score_pct']}% "
            f"({report['passed_count']}/{report['total_count']}) via {report['engine']}"
        )
        for item in report["criteria"]:
            mark = "PASS" if item["passed"] else "FAIL"
            print(f"  - {mark:4s} {item['id']} (p={item['probability']:.2f}): {item['detail']}")

    return 0 if report["score_pct"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
