-- Server-issued single-use import preview identifiers (API-003).
-- Bulk zone imports bind X-Import-Preview-Id to the normalized plan_hash,
-- target zone, mode, and base ETag with a bounded expiry and atomic consumption.

CREATE TABLE IF NOT EXISTS import_previews (
    preview_id TEXT PRIMARY KEY,
    plan_hash TEXT NOT NULL,
    zone_name TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('create', 'replace')),
    base_etag TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS import_previews_expires_at_idx
    ON import_previews (expires_at);
