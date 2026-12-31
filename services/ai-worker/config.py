"""Configuration loading for the Self-Healing AIOps AI worker."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional when running minimal test env
    load_dotenv = None

VALID_AI_MODES = frozenset({"auto", "gemini", "decision2", "mock"})


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    return default


def _default_repo_root() -> Path:
    # services/ai-worker/config.py -> repo root is two parents up when run from repo,
    # or /app when copied directly inside container.
    here = Path(__file__).resolve().parent
    if (here / "ansible").is_dir():
        return here
    if (here.parent.parent / "ansible").is_dir():
        return here.parent.parent
    return here


@dataclass(frozen=True)
class WorkerConfig:
    rabbitmq_url: str
    logs_queue: str
    incidents_queue: str
    database_url: str
    google_api_key: str
    gemini_model: str
    ai_mode: str
    remediation_dry_run: bool
    ansible_playbooks_dir: Path
    ansible_inventory: Path
    ansible_timeout_seconds: int
    log_level: str

    @classmethod
    def from_env(cls) -> WorkerConfig:
        if load_dotenv is not None:
            load_dotenv()

        root = _default_repo_root()
        ai_mode = os.getenv("AI_MODE", "auto").strip().lower()
        if ai_mode not in VALID_AI_MODES:
            ai_mode = "auto"

        timeout_raw = os.getenv("ANSIBLE_TIMEOUT_SECONDS", "60").strip()
        try:
            timeout = max(5, int(timeout_raw))
        except ValueError:
            timeout = 60

        playbooks_dir = Path(
            os.getenv("ANSIBLE_PLAYBOOKS_DIR", str(root / "ansible" / "playbooks"))
        ).resolve()
        inventory_path = Path(
            os.getenv("ANSIBLE_INVENTORY", str(root / "ansible" / "inventory.ini"))
        ).resolve()

        return cls(
            rabbitmq_url=os.getenv(
                "RABBITMQ_URL", "amqp://guest:guest@localhost:5672/"
            ).strip(),
            logs_queue=os.getenv("LOGS_QUEUE", "logs_queue").strip() or "logs_queue",
            incidents_queue=os.getenv("INCIDENTS_QUEUE", "incidents_queue").strip()
            or "incidents_queue",
            database_url=os.getenv("DATABASE_URL", "").strip(),
            google_api_key=os.getenv("GOOGLE_API_KEY", "").strip(),
            gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
            or "gemini-2.5-flash",
            ai_mode=ai_mode,
            remediation_dry_run=_parse_bool(
                os.getenv("REMEDIATION_DRY_RUN"), default=True
            ),
            ansible_playbooks_dir=playbooks_dir,
            ansible_inventory=inventory_path,
            ansible_timeout_seconds=timeout,
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
        )
