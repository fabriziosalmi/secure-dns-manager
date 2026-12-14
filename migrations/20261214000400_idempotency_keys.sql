-- Server-side Idempotency-Key storage for safe write retries (MGMT-029).
CREATE TABLE IF NOT EXISTS idempotency_keys (
    key            TEXT NOT NULL,
    actor          TEXT NOT NULL,
    method         TEXT NOT NULL,
    path           TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    status_code    SMALLINT NOT NULL,
    response_etag  TEXT,
    response_body  BYTEA NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (key, actor, method, path)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_keys_created_at
    ON idempotency_keys (created_at);
