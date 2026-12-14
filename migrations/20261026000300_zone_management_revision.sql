-- Management revisions are monotonic concurrency tokens, independent of DNS SOA serials.
ALTER TABLE zones ADD COLUMN revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0);
