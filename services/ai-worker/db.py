"""Incident ledger persistence backed by PostgreSQL (prod) or SQLite (offline tests)."""

from __future__ import annotations

import logging
import sqlite3
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class IncidentRecord:
    service: str
    environment: str
    level: str
    severity: str
    original_log: str
    diagnosis: str
    action: str
    remediation_status: str
    dry_run: bool
    id: int | None = None
    created_at: str | None = None


class IncidentRepository(ABC):
    """Repository interface for storing and querying analyzed incidents."""

    @abstractmethod
    def init_schema(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def save_incident(self, record: IncidentRecord) -> int:
        raise NotImplementedError

    @abstractmethod
    def get_by_id(self, incident_id: int) -> IncidentRecord | None:
        raise NotImplementedError

    @abstractmethod
    def list_recent(self, limit: int = 50) -> list[IncidentRecord]:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        raise NotImplementedError


class SQLiteIncidentRepository(IncidentRepository):
    """Lightweight SQLite repository for fast offline tests and local demos."""

    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self.init_schema()

    def init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                service            TEXT NOT NULL,
                environment        TEXT NOT NULL,
                level              TEXT NOT NULL,
                severity           TEXT NOT NULL,
                original_log       TEXT NOT NULL,
                diagnosis          TEXT NOT NULL,
                action             TEXT NOT NULL,
                remediation_status TEXT NOT NULL,
                dry_run            INTEGER NOT NULL DEFAULT 1,
                created_at         TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def save_incident(self, record: IncidentRecord) -> int:
        created_at = record.created_at or datetime.now(timezone.utc).isoformat()
        cur = self._conn.execute(
            """
            INSERT INTO incidents (
                service, environment, level, severity, original_log,
                diagnosis, action, remediation_status, dry_run, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.service,
                record.environment,
                record.level,
                record.severity,
                record.original_log,
                record.diagnosis,
                record.action,
                record.remediation_status,
                1 if record.dry_run else 0,
                created_at,
            ),
        )
        self._conn.commit()
        assert cur.lastrowid is not None
        return int(cur.lastrowid)

    def _row_to_record(self, row: sqlite3.Row) -> IncidentRecord:
        return IncidentRecord(
            id=int(row["id"]),
            service=str(row["service"]),
            environment=str(row["environment"]),
            level=str(row["level"]),
            severity=str(row["severity"]),
            original_log=str(row["original_log"]),
            diagnosis=str(row["diagnosis"]),
            action=str(row["action"]),
            remediation_status=str(row["remediation_status"]),
            dry_run=bool(row["dry_run"]),
            created_at=str(row["created_at"]),
        )

    def get_by_id(self, incident_id: int) -> IncidentRecord | None:
        row = self._conn.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_recent(self, limit: int = 50) -> list[IncidentRecord]:
        rows = self._conn.execute(
            "SELECT * FROM incidents ORDER BY id DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def close(self) -> None:
        self._conn.close()


class PostgresIncidentRepository(IncidentRepository):
    """PostgreSQL incident ledger repository using psycopg v3."""

    def __init__(self, dsn: str) -> None:
        try:
            import psycopg
        except ImportError as exc:  # pragma: no cover - requires psycopg install
            raise RuntimeError(
                "psycopg is required for PostgreSQL persistence"
            ) from exc

        self._dsn = dsn
        self._conn: Any = psycopg.connect(dsn, autocommit=True)
        self.init_schema()

    def init_schema(self) -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id                 BIGSERIAL PRIMARY KEY,
                    service            VARCHAR(128) NOT NULL,
                    environment        VARCHAR(32)  NOT NULL,
                    level              VARCHAR(32)  NOT NULL,
                    severity           VARCHAR(32)  NOT NULL,
                    original_log       TEXT         NOT NULL,
                    diagnosis          TEXT         NOT NULL,
                    action             VARCHAR(64)  NOT NULL,
                    remediation_status VARCHAR(64)  NOT NULL,
                    dry_run            BOOLEAN      NOT NULL DEFAULT TRUE,
                    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
                )
                """
            )

    def save_incident(self, record: IncidentRecord) -> int:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO incidents (
                    service, environment, level, severity, original_log,
                    diagnosis, action, remediation_status, dry_run
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    record.service,
                    record.environment,
                    record.level,
                    record.severity,
                    record.original_log,
                    record.diagnosis,
                    record.action,
                    record.remediation_status,
                    bool(record.dry_run),
                ),
            )
            row = cur.fetchone()
            return int(row[0])

    def _row_to_record(self, row: tuple[Any, ...]) -> IncidentRecord:
        created = row[10]
        return IncidentRecord(
            id=int(row[0]),
            service=str(row[1]),
            environment=str(row[2]),
            level=str(row[3]),
            severity=str(row[4]),
            original_log=str(row[5]),
            diagnosis=str(row[6]),
            action=str(row[7]),
            remediation_status=str(row[8]),
            dry_run=bool(row[9]),
            created_at=created.isoformat() if hasattr(created, "isoformat") else str(created),
        )

    def get_by_id(self, incident_id: int) -> IncidentRecord | None:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, service, environment, level, severity, original_log,
                       diagnosis, action, remediation_status, dry_run, created_at
                FROM incidents WHERE id = %s
                """,
                (incident_id,),
            )
            row = cur.fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_recent(self, limit: int = 50) -> list[IncidentRecord]:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, service, environment, level, severity, original_log,
                       diagnosis, action, remediation_status, dry_run, created_at
                FROM incidents ORDER BY id DESC LIMIT %s
                """,
                (max(1, int(limit)),),
            )
            return [self._row_to_record(row) for row in cur.fetchall()]

    def close(self) -> None:
        self._conn.close()


def create_repository(database_url: str) -> IncidentRepository:
    """Create the appropriate repository backend from DATABASE_URL."""
    url = (database_url or "").strip()
    if url.startswith(("postgres://", "postgresql://")):
        return PostgresIncidentRepository(url)
    if url.startswith("sqlite:///"):
        return SQLiteIncidentRepository(url.removeprefix("sqlite:///"))
    if url == "sqlite:///:memory:" or not url:
        if not url:
            LOGGER.warning(
                "DATABASE_URL is not set; using ephemeral in-memory SQLite incident ledger"
            )
        return SQLiteIncidentRepository(":memory:")
    raise ValueError(f"Unsupported DATABASE_URL scheme: {url}")
