-- Composite index for active import preview cap checks (WHERE consumed_at IS NULL AND expires_at > now()).
CREATE INDEX IF NOT EXISTS import_previews_consumed_expires_idx
    ON import_previews (consumed_at, expires_at);
