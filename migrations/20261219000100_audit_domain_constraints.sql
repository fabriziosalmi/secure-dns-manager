-- Enforce domain invariants in PostgreSQL (DRACON-DOM-01, DRACON-DOM-02, DRACON-DOM-05).

ALTER TABLE records
    ADD CONSTRAINT records_ttl_rfc2181_check
        CHECK (ttl BETWEEN 0 AND 2147483647),
    ADD CONSTRAINT records_rclass_check
        CHECK (rclass IN ('IN', 'CH', 'HS'));

ALTER TABLE runtime_settings
    ADD CONSTRAINT runtime_settings_value_secret_exclusive_check
        CHECK (
            (is_secret = TRUE AND value_json IS NULL)
            OR (is_secret = FALSE AND secret_value IS NULL)
        );

ALTER TABLE jobs
    ADD CONSTRAINT jobs_terminal_completed_at_check
        CHECK (
            (state IN ('succeeded', 'failed', 'cancelled') AND completed_at IS NOT NULL)
            OR (state IN ('queued', 'running', 'cancellation_requested') AND completed_at IS NULL)
        );
