-- Explicit outcome column for audit_events (SEC-007: committed vs denied).
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT 'committed';
