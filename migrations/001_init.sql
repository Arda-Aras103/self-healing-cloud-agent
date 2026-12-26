-- Self-Healing Cloud Agent: Incident Ledger Schema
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
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at
    ON incidents (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_env_severity
    ON incidents (environment, severity);

CREATE INDEX IF NOT EXISTS idx_incidents_service
    ON incidents (service);
