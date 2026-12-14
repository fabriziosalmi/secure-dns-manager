-- Tamper-evident cryptographic SHA-256 hash chain on audit_events (OPS-005).
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS event_hash TEXT NOT NULL DEFAULT '';
