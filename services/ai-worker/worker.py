"""Event-driven AIOps worker consuming logs, running safe remediation, and publishing incidents."""

from __future__ import annotations

import json
import logging
import signal
import sys
import time
from datetime import datetime, timezone
from typing import Any

from analyzer import LogAnalyzer
from config import WorkerConfig
from db import IncidentRecord, IncidentRepository, create_repository
from remediator import SafeRemediator

LOGGER = logging.getLogger("ai_worker")


def process_log_event(
    log_entry: dict[str, Any],
    *,
    analyzer: LogAnalyzer,
    remediator: SafeRemediator,
    repository: IncidentRepository,
) -> dict[str, Any]:
    """Run analyze -> remediate -> persist and return the incident event payload."""
    service = str(log_entry.get("service", "unknown-service")).strip() or "unknown-service"
    environment = str(log_entry.get("environment", "dev")).strip().lower() or "dev"
    level = str(log_entry.get("level", "INFO")).strip().upper() or "INFO"
    original_log = str(log_entry.get("message", "")).strip()

    analysis = analyzer.analyze(log_entry)
    remediation = remediator.remediate(
        action=analysis.action,
        service=service,
        environment=environment,
    )

    timestamp = datetime.now(timezone.utc).isoformat()
    record = IncidentRecord(
        service=service,
        environment=environment,
        level=level,
        severity=analysis.severity,
        original_log=original_log or "(empty log message)",
        diagnosis=analysis.diagnosis,
        action=remediation.action,
        remediation_status=remediation.status,
        dry_run=remediation.dry_run,
        created_at=timestamp,
    )
    incident_id = repository.save_incident(record)

    return {
        "incident_id": f"inc-{incident_id}",
        "service": record.service,
        "environment": record.environment,
        "level": record.level,
        "severity": record.severity,
        "original_log": record.original_log,
        "diagnosis": record.diagnosis,
        "action": record.action,
        "remediation_status": record.remediation_status,
        "dry_run": record.dry_run,
        "analysis_source": analysis.source,
        "timestamp": timestamp,
    }


class AIOpsWorker:
    """RabbitMQ consumer with manual acks, reconnect backoff, and graceful shutdown."""

    def __init__(
        self,
        config: WorkerConfig,
        *,
        analyzer: LogAnalyzer | None = None,
        remediator: SafeRemediator | None = None,
        repository: IncidentRepository | None = None,
    ) -> None:
        self.config = config
        self.analyzer = analyzer or LogAnalyzer(
            api_key=config.google_api_key,
            model=config.gemini_model,
            ai_mode=config.ai_mode,
        )
        self.remediator = remediator or SafeRemediator(
            playbooks_dir=config.ansible_playbooks_dir,
            inventory_path=config.ansible_inventory,
            dry_run=config.remediation_dry_run,
            timeout_seconds=config.ansible_timeout_seconds,
        )
        self.repository = repository or create_repository(config.database_url)
        self._running = True

    def request_stop(self, *_args: Any) -> None:
        LOGGER.info("Shutdown signal received; finishing in-flight work")
        self._running = False

    def run(self) -> None:
        import pika
        from pika.exceptions import AMQPConnectionError, StreamLostError

        backoff = 1.0
        max_backoff = 10.0

        while self._running:
            connection = None
            try:
                LOGGER.info(
                    "Connecting to RabbitMQ (logs_queue=%s, incidents_queue=%s, dry_run=%s, ai_mode=%s)",
                    self.config.logs_queue,
                    self.config.incidents_queue,
                    self.config.remediation_dry_run,
                    self.config.ai_mode,
                )
                params = pika.URLParameters(self.config.rabbitmq_url)
                connection = pika.BlockingConnection(params)
                channel = connection.channel()
                channel.queue_declare(queue=self.config.logs_queue, durable=True)
                channel.queue_declare(queue=self.config.incidents_queue, durable=True)
                channel.basic_qos(prefetch_count=1)

                backoff = 1.0
                LOGGER.info("Worker ready and consuming from %s", self.config.logs_queue)

                for method, _props, body in channel.consume(
                    queue=self.config.logs_queue,
                    auto_ack=False,
                    inactivity_timeout=1.0,
                ):
                    if not self._running:
                        break
                    if method is None:
                        continue
                    self._handle_delivery(channel, method.delivery_tag, body, pika)

                channel.cancel()
            except (AMQPConnectionError, StreamLostError, OSError) as exc:
                if not self._running:
                    break
                LOGGER.warning(
                    "RabbitMQ connection lost (%s); reconnecting in %.1fs",
                    exc,
                    backoff,
                )
                self._sleep_interruptible(backoff)
                backoff = min(backoff * 2.0, max_backoff)
            finally:
                if connection is not None and connection.is_open:
                    try:
                        connection.close()
                    except Exception as close_exc:
                        LOGGER.warning("Error closing RabbitMQ connection: %s", close_exc)

        self.repository.close()
        LOGGER.info("AI worker shut down cleanly")

    def _sleep_interruptible(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while self._running and time.monotonic() < deadline:
            time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))

    def _handle_delivery(
        self, channel: Any, delivery_tag: int, body: bytes, pika_mod: Any
    ) -> None:
        try:
            log_entry = json.loads(body.decode("utf-8"))
            if not isinstance(log_entry, dict):
                raise ValueError("log payload must be a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            LOGGER.error("Rejecting malformed log payload: %s", exc)
            channel.basic_nack(delivery_tag=delivery_tag, requeue=False)
            return

        try:
            incident_payload = process_log_event(
                log_entry,
                analyzer=self.analyzer,
                remediator=self.remediator,
                repository=self.repository,
            )
            channel.basic_publish(
                exchange="",
                routing_key=self.config.incidents_queue,
                body=json.dumps(incident_payload).encode("utf-8"),
                properties=pika_mod.BasicProperties(
                    delivery_mode=2,
                    content_type="application/json",
                ),
            )
            channel.basic_ack(delivery_tag=delivery_tag)
            LOGGER.info(
                "Processed incident=%s service=%s env=%s severity=%s action=%s status=%s",
                incident_payload["incident_id"],
                incident_payload["service"],
                incident_payload["environment"],
                incident_payload["severity"],
                incident_payload["action"],
                incident_payload["remediation_status"],
            )
        except Exception as exc:
            LOGGER.exception("Transient failure processing log delivery: %s", exc)
            channel.basic_nack(delivery_tag=delivery_tag, requeue=True)


def main() -> None:
    cfg = WorkerConfig.from_env()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    worker = AIOpsWorker(cfg)
    signal.signal(signal.SIGINT, worker.request_stop)
    signal.signal(signal.SIGTERM, worker.request_stop)
    worker.run()


if __name__ == "__main__":
    main()
