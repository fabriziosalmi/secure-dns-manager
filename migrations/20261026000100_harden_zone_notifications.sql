-- Cascading record deletes can fire after the parent zone row has been
-- removed. In that case the record trigger has no zone name to publish; the
-- zone trigger already carries the required invalidation. Avoid a NULL
-- pg_notify payload, which would otherwise abort the transaction.
CREATE OR REPLACE FUNCTION notify_zone_change() RETURNS trigger AS $$
DECLARE
    zone_name TEXT;
BEGIN
    IF TG_TABLE_NAME = 'zones' THEN
        IF TG_OP = 'DELETE' THEN
            zone_name := OLD.name;
        ELSE
            zone_name := NEW.name;
        END IF;
    ELSE
        IF TG_OP = 'DELETE' THEN
            SELECT z.name INTO zone_name FROM zones z WHERE z.id = OLD.zone_id;
        ELSE
            SELECT z.name INTO zone_name FROM zones z WHERE z.id = NEW.zone_id;
        END IF;
    END IF;

    IF zone_name IS NOT NULL THEN
        PERFORM pg_notify('rdns_zone_change', zone_name);
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
