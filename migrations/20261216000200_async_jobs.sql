-- Persistent asynchronous jobs table with explicit retention and bounded progress (MGMT-015, MGMT-027).

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN (
            'queued',
            'running',
            'succeeded',
            'failed',
            'cancellation_requested',
            'cancelled'
        )
    ),
    actor TEXT NOT NULL,
    target_zone TEXT,
    progress_percent SMALLINT NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100),
    progress_message TEXT NOT NULL DEFAULT '',
    result_json JSONB,
    error_code TEXT,
    error_message TEXT,
    retention_days INTEGER NOT NULL DEFAULT 7 CHECK (retention_days >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS jobs_state_created_idx
    ON jobs (state, created_at DESC);

CREATE INDEX IF NOT EXISTS jobs_actor_state_idx
    ON jobs (actor, state);

CREATE INDEX IF NOT EXISTS jobs_terminal_completed_idx
    ON jobs (completed_at)
    WHERE state IN ('succeeded', 'failed', 'cancelled');
