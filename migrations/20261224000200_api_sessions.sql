-- Sessions of people who signed in through the identity provider (SEC-015).
-- Only the SHA-256 digest of a session token is stored. `groups` holds the
-- groups that [[api.oidc.roles]] named at sign-in; the roles are worked out
-- from the configuration on every request, never stored.
CREATE TABLE IF NOT EXISTS api_sessions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_sha256 BYTEA NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    actor TEXT NOT NULL,
    groups TEXT[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS api_sessions_expires_idx ON api_sessions (expires_at);
CREATE INDEX IF NOT EXISTS api_sessions_subject_idx ON api_sessions (issuer, subject, id);
