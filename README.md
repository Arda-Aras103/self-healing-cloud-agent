# Self-Healing Cloud Agent

Event-driven AIOps pipeline built with Go, Python, RabbitMQ, PostgreSQL, and Ansible. Ingests structured service logs, classifies incidents with Gemini (with automatic deterministic fallback), runs strictly allowlisted Ansible remediation playbooks under dry-run and production guardrails, records an audit ledger in PostgreSQL, and routes high-severity alerts to downstream webhooks.

## Demo

![Self-Healing Cloud Agent Demo](assets/demo.gif)

## Architecture

```mermaid
flowchart LR
    HTTP["HTTP Client<br/>POST /ingest"] --> Producer["Go Producer<br/>HTTP API + Simulator"]
    Producer --> LogsQ[("RabbitMQ<br/>logs_queue")]
    LogsQ --> Worker["Python AI Worker<br/>Gemini + Rule Fallback"]
    Worker --> Policy{"Safety Guardrails<br/>Allowlist + Dry-Run + Prod Block"}
    Policy -- "dev / staging allowlisted" --> Ansible["Ansible Playbooks<br/>--check by default"]
    Policy -- "prod or unknown action" --> Escalate["Escalate to Human"]
    Worker --> PG[("PostgreSQL 15<br/>incidents ledger")]
    Worker --> IncQ[("RabbitMQ<br/>incidents_queue")]
    IncQ --> Receiver["Go Receiver<br/>Manual Ack/Nack Router"]
    Receiver -- "HIGH / CRITICAL" --> Webhook["Alert Webhook<br/>HTTP POST"]
```

## Components

| Path | Language / Tech | Responsibility |
| --- | --- | --- |
| `services/producer/` | Go 1.24 | HTTP ingestion (`POST /ingest`, `GET /healthz`) and multi-service log simulator (`--mode simulate\|http\|both`). |
| `services/ai-worker/` | Python 3.12 | Consumes `logs_queue`, runs Gemini/rule analysis, enforces remediation guardrails, persists to PostgreSQL, publishes to `incidents_queue`. |
| `services/receiver/` | Go 1.24 | Consumes `incidents_queue` with manual `ack`/`nack`, routes by severity (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), delivers optional alert webhooks. |
| `ansible/` | Ansible YAML | Vetted, check-mode-safe remediation playbooks (`restart_service`, `clear_cache`, `cleanup_disk`, `check_db_connections`). |
| `migrations/001_init.sql` | PostgreSQL 15 | Incident audit ledger schema auto-applied on container initialization. |

## Safety Model

An LLM never gets shell access in this pipeline. Remediation is guarded at three independent layers:

1. **Strict Action Allowlist**: The analyzer only accepts structured JSON with `action` in `{restart_service, clear_cache, cleanup_disk, check_db_connections, escalate_human, no_action}`. Any unknown action or shell string is rejected without spawning a subprocess. `subprocess.run` is always called with `shell=False` and validated target identifiers (`^[a-zA-Z0-9._-]+$`).
2. **Dry-Run Default**: `REMEDIATION_DRY_RUN` defaults to `true`, appending `--check` to every `ansible-playbook` invocation unless explicitly disabled for non-production environments.
3. **Double-Gate `env=prod` Guardrail (+ Playbook Assert)**:
   - Policy gate in `SafeRemediator.remediate()` blocks automated mutation on `prod`/`production` regardless of `REMEDIATION_DRY_RUN` and escalates to `escalate_human`.
   - Execution gate in `SafeRemediator._run_playbook()` raises `PermissionError` if called directly for `prod`.
   - Every Ansible playbook includes an `ansible.builtin.assert` task refusing execution against `prod`, and `ansible/inventory.ini` intentionally excludes production hosts.

## Quick Start (Docker Compose)

```bash
cp .env.example .env
# Optional: set GOOGLE_API_KEY in .env (leaves AI_MODE=auto on deterministic rules if empty)
docker compose up --build -d
```

Send a test log event via HTTP:

```bash
curl -sS -X POST http://localhost:8080/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "service": "media-ingestor",
    "environment": "staging",
    "level": "ERROR",
    "message": "Disk usage at 96% on /var/log/app volume"
  }'
```

Check health and inspect logs:

```bash
curl -sS http://localhost:8080/healthz
docker compose logs -f ai-worker receiver
```

Query stored incidents in PostgreSQL:

```bash
docker compose exec postgres psql -U aiops -d aiopsdb \
  -c "SELECT id, service, environment, severity, action, remediation_status, dry_run, created_at FROM incidents ORDER BY id DESC LIMIT 10;"
```

Shut down and clean up:

```bash
docker compose down -v
```

## Local Tests (No Broker or Database Required)

```bash
# Go producer & receiver (format, vet, race tests, build)
cd services/producer && go vet ./... && go test -race -v ./... && go build ./...
cd ../receiver && go vet ./... && go test -race -v ./... && go build ./...

# Python AI worker (analyzer, remediator guardrails, offline SQLite ledger)
cd ../..
pytest -v services/ai-worker/tests

# Validate Ansible playbooks and Docker Compose YAML
python3 -c "import yaml, glob; [yaml.safe_load(open(f)) for f in glob.glob('ansible/playbooks/*.yml') + ['docker-compose.yml']]"
```

If `just` is installed, run `just test` and `just lint`.

## Honest Scope Notes

This is a clean v1.0 reference implementation designed for local verification and portfolio clarity. Before running against real cloud clusters, add:

- TLS/mTLS and non-default credentials managed via a secrets store (Vault / AWS Secrets Manager) for RabbitMQ and PostgreSQL.
- Dead-letter exchanges (DLX) and bounded retry counters on RabbitMQ queues for poison or persistently failing webhook deliveries.
- Real SSH host groups and least-privilege service accounts in `ansible/inventory.ini` (the checked-in inventory targets `localhost` for safe local dry-runs).
- Prometheus `/metrics` endpoints and OpenTelemetry trace propagation across producer, worker, and receiver.

## Troubleshooting & Architectural Trade-offs

- **Bounded Retry Loops vs. Blind Auto-Restart:** Early AIOps prototypes risk infinite restart loops when root cause is a bad config or OOM limit. `AutoRemediationPolicy` caps automated runs (`max_retries=2` per cooldown window) and escalates with a declarative Argo CD Kustomize GitOps PR draft instead of mutating live state.
- **Defense-in-Depth Production Guardrail:** Production environments (`prod`/`production`) are blocked at both policy evaluation and playbook execution layers—even in `--check` dry-run—generating a reviewable GitOps PR draft instead.
- **Bearer Auth & SSRF Hardening:** `/ingest` requires a shared Bearer token, webhook clients disable redirects and block cloud metadata IPs (`169.254.169.254`), and Docker Compose binds ports to `127.0.0.1` by default.

## Teardown / Cleanup

```bash
docker compose down -v
# Or on Kubernetes:
kubectl delete -k k8s/
```

## License

MIT — see [LICENSE](LICENSE).
