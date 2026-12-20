-- audit_events is append-only also against TRUNCATE, and only the schema owner
-- may write the audit trail's history or the migration ledger (SEC-006, SEC-007).
--
-- The row-level trigger from 20261214000100 does not fire on TRUNCATE.
DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events;
CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_events_mutation();

-- Default privileges give every new table full DML to the serving role. Take back,
-- from every grantee except the owner, the rights that would let it rewrite the
-- audit trail or forge the migration ledger. No role name is assumed here.
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT c.relname, a.privilege_type, a.grantee
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(c.relacl) AS a
        WHERE n.nspname = 'public'
          AND a.grantee <> c.relowner
          AND (
              (c.relname = 'audit_events'
                  AND a.privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE'))
              OR (c.relname = '_sqlx_migrations'
                  AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE'))
          )
    LOOP
        EXECUTE format(
            'REVOKE %s ON public.%I FROM %s',
            r.privilege_type,
            r.relname,
            CASE WHEN r.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(r.grantee)) END
        );
    END LOOP;
END
$$;
