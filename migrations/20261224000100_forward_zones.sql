-- Forward zones managed through the API (MGMT-018). An entry here overrides
-- the [[resolver.forward_zones]] entry of the same name in the configuration
-- file. The revision covers the whole collection.
CREATE TABLE IF NOT EXISTS forward_zones (
    name TEXT PRIMARY KEY,
    transport TEXT NOT NULL CHECK (transport IN ('plain', 'dot', 'doh', 'doq')),
    forwarders JSONB NOT NULL
        CHECK (jsonb_typeof(forwarders) = 'array' AND jsonb_array_length(forwarders) > 0),
    dnssec BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS forward_zones_meta (
    singleton SMALLINT PRIMARY KEY CHECK (singleton = 1),
    revision BIGINT NOT NULL DEFAULT 1
);

INSERT INTO forward_zones_meta (singleton, revision)
VALUES (1, 1)
ON CONFLICT (singleton) DO NOTHING;
