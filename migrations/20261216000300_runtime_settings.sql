-- Persistent runtime settings and redacted configuration secrets (MGMT-018, MGMT-028, SEC-011).

CREATE TABLE IF NOT EXISTS runtime_settings (
    key TEXT PRIMARY KEY,
    value_json JSONB,
    is_secret BOOLEAN NOT NULL DEFAULT FALSE,
    secret_value TEXT,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS settings_meta (
    singleton SMALLINT PRIMARY KEY CHECK (singleton = 1),
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO settings_meta (singleton, revision)
VALUES (1, 1)
ON CONFLICT (singleton) DO NOTHING;
