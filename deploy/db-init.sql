-- Idempotent database initialization for rDNS. Run it as the bootstrap superuser
-- (POSTGRES_USER) before every `rdns --migrate-only`; running it again changes nothing.
--
-- Roles:
--   rdns_migrate  owns every object in schema public and applies migrations (DDL).
--   rdns_app      serving role: data access only, no DDL, no temporary tables,
--                 append-only on audit_events, read-only on _sqlx_migrations.
-- The bootstrap superuser is never used at runtime.
--
-- Passwords come from the environment (RDNS_APP_PASSWORD, RDNS_MIGRATE_PASSWORD)
-- through psql's \getenv, never from a command line.

\set ON_ERROR_STOP on

\getenv app_pwd RDNS_APP_PASSWORD
\getenv mig_pwd RDNS_MIGRATE_PASSWORD

-- 1. Create the roles if missing, and reset their attributes on every run, so a
--    role created earlier with more rights is brought back to the least ones.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'rdns_migrate') THEN
        CREATE ROLE rdns_migrate;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'rdns_app') THEN
        CREATE ROLE rdns_app;
    END IF;
END
$$;

ALTER ROLE rdns_migrate WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE rdns_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;

-- 2. Passwords.
ALTER ROLE rdns_app WITH PASSWORD :'app_pwd';
ALTER ROLE rdns_migrate WITH PASSWORD :'mig_pwd';

-- 3. Neither role is a member of any other role: a membership would carry the
--    other role's rights (rdns_app in rdns_migrate would own every table, and
--    pg_execute_server_program would allow COPY ... TO PROGRAM).
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT pg_get_userbyid(m.roleid) AS granted,
               pg_get_userbyid(m.member) AS member,
               pg_get_userbyid(m.grantor) AS grantor
        FROM pg_auth_members m
        WHERE m.member IN ('rdns_app'::regrole, 'rdns_migrate'::regrole)
    LOOP
        -- GRANTED BY: since PostgreSQL 16 a REVOKE without it removes only the
        -- grants made by the current role and silently keeps the others.
        EXECUTE format('REVOKE %I FROM %I GRANTED BY %I CASCADE', r.granted, r.member, r.grantor);
    END LOOP;
END
$$;

-- 4. Database and schema rights. PUBLIC loses CONNECT and TEMPORARY on this
--    database and CREATE on schema public; the two roles get only what they use.
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM rdns_app, rdns_migrate', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO rdns_migrate, rdns_app', current_database());
END
$$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM rdns_app;
GRANT USAGE, CREATE ON SCHEMA public TO rdns_migrate;
GRANT USAGE ON SCHEMA public TO rdns_app;

-- 5. Move ownership of every existing object in schema public to rdns_migrate,
--    so a database created by the old single-superuser layout is upgraded in place.
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN (SELECT tablename FROM pg_tables WHERE schemaname = 'public') LOOP
        EXECUTE format('ALTER TABLE public.%I OWNER TO rdns_migrate', r.tablename);
    END LOOP;

    FOR r IN (SELECT sequencename FROM pg_sequences WHERE schemaname = 'public') LOOP
        EXECUTE format('ALTER SEQUENCE public.%I OWNER TO rdns_migrate', r.sequencename);
    END LOOP;

    FOR r IN (
        SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args
        FROM pg_proc p
        JOIN pg_namespace n ON p.pronamespace = n.oid
        WHERE n.nspname = 'public'
    ) LOOP
        EXECUTE format('ALTER FUNCTION public.%I(%s) OWNER TO rdns_migrate', r.proname, r.args);
    END LOOP;
END
$$;

-- 6. rdns_app rights on existing tables, set per table in one transaction (a DO
--    block), so a rerun never opens a window with broader rights:
--      _sqlx_migrations  SELECT
--      audit_events      SELECT, INSERT
--      every other table SELECT, INSERT, UPDATE, DELETE
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN (SELECT tablename FROM pg_tables WHERE schemaname = 'public') LOOP
        EXECUTE format('REVOKE ALL ON public.%I FROM rdns_app', r.tablename);
        IF r.tablename = '_sqlx_migrations' THEN
            EXECUTE format('GRANT SELECT ON public.%I TO rdns_app', r.tablename);
        ELSIF r.tablename = 'audit_events' THEN
            EXECUTE format('GRANT SELECT, INSERT ON public.%I TO rdns_app', r.tablename);
        ELSE
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO rdns_app', r.tablename);
        END IF;
    END LOOP;

    FOR r IN (SELECT sequencename FROM pg_sequences WHERE schemaname = 'public') LOOP
        EXECUTE format('REVOKE ALL ON SEQUENCE public.%I FROM rdns_app', r.sequencename);
        EXECUTE format('GRANT USAGE, SELECT, UPDATE ON SEQUENCE public.%I TO rdns_app', r.sequencename);
    END LOOP;
END
$$;

-- 7. Future tables and sequences created by rdns_migrate. Migration
--    20261220000100 narrows audit_events and _sqlx_migrations after they exist.
ALTER DEFAULT PRIVILEGES FOR ROLE rdns_migrate IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO rdns_app;

ALTER DEFAULT PRIVILEGES FOR ROLE rdns_migrate IN SCHEMA public
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO rdns_app;
