-- Partial index for fast lookup of active records by type within a zone (e.g. SRV validation, DNAME rules)
CREATE INDEX IF NOT EXISTS idx_records_zone_active_rtype ON records(zone_id, rtype) WHERE active = TRUE;
