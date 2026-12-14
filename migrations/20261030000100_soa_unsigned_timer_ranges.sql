-- Preserve RFC 1035 unsigned SOA timer values without signed INTEGER narrowing.
ALTER TABLE zones
    ALTER COLUMN soa_refresh TYPE BIGINT USING soa_refresh::BIGINT,
    ALTER COLUMN soa_retry TYPE BIGINT USING soa_retry::BIGINT,
    ALTER COLUMN soa_expire TYPE BIGINT USING soa_expire::BIGINT,
    ALTER COLUMN soa_minimum TYPE BIGINT USING soa_minimum::BIGINT;

ALTER TABLE zones
    ADD CONSTRAINT zones_soa_serial_u32 CHECK (soa_serial BETWEEN 0 AND 4294967295),
    ADD CONSTRAINT zones_soa_refresh_u32 CHECK (soa_refresh BETWEEN 0 AND 4294967295),
    ADD CONSTRAINT zones_soa_retry_u32 CHECK (soa_retry BETWEEN 0 AND 4294967295),
    ADD CONSTRAINT zones_soa_expire_u32 CHECK (soa_expire BETWEEN 0 AND 4294967295),
    ADD CONSTRAINT zones_soa_minimum_u32 CHECK (soa_minimum BETWEEN 0 AND 4294967295),
    ADD CONSTRAINT zones_soa_ttl_rfc2181 CHECK (soa_ttl BETWEEN 0 AND 2147483647);
