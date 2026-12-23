-- Sawabona: a restricted database account for the application.
--
-- Today the API and the CLI connect as a superuser. A superuser can disable a
-- trigger, rewrite a table, delete a log. While that holds, no protection
-- placed in the database binds anything: the application can take it off.
--
-- This script creates `sawabona_app`, which reads and writes rows but owns no
-- table. In PostgreSQL only a table's owner may create, drop or disable its
-- triggers, and `session_replication_role` — the other way past a trigger —
-- is superuser-only. A role that owns nothing and is no superuser therefore
-- cannot get around the audit trigger in script 02.
--
-- The tables stay owned by `postgres`, which stays the migration account. The
-- application no longer issues DDL (see SAWABONA_DATABASE__AUTO_MIGRATE).
--
-- Run with:
--   psql -h <host> -U postgres -d sawabona \
--        -v app_password="'<strong-password>'" \
--        -f scripts/sql/01_app_role.sql
--
-- Idempotent: re-running it changes nothing.

\set ON_ERROR_STOP on

BEGIN;

-- 1. The role. No superuser, no creating databases or roles.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sawabona_app') THEN
        CREATE ROLE sawabona_app LOGIN;
    END IF;
END
$$;

ALTER ROLE sawabona_app
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

ALTER ROLE sawabona_app PASSWORD :app_password;

-- 2. Nobody else comes in through this database.
--    :DBNAME is whatever database psql is connected to, so the script acts
--    where it is run and never on another one.
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO sawabona_app;

-- 3. The schema: walk through it, yes; create objects in it, no.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM sawabona_app;
GRANT USAGE ON SCHEMA public TO sawabona_app;

-- 4. The data: read and write rows.
GRANT SELECT, INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA public TO sawabona_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sawabona_app;

-- 5. The audit log is written, never rewritten.
--    Without this, covering your tracks is an ordinary DELETE.
REVOKE UPDATE, DELETE ON license_audit_log FROM sawabona_app;
GRANT SELECT, INSERT ON license_audit_log TO sawabona_app;

--    The one rewrite the trail allows: blanking WHO it was, after the
--    retention window. `sawabona_redact_audit_identity(cutoff)` runs as the
--    table's owner and sets two columns to NULL on rows older than the cutoff,
--    nothing else. Installed by `sawabona db migrate`; the hourly sweep calls
--    it, and until it did (2026-10-06) the sweep was refused by the REVOKE
--    above, every hour, so no address in the audit log was ever erased.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.proname = 'sawabona_redact_audit_identity'
    ) THEN
        GRANT EXECUTE ON FUNCTION public.sawabona_redact_audit_identity(TIMESTAMPTZ) TO sawabona_app;
    ELSE
        RAISE NOTICE 'sawabona_redact_audit_identity() is not installed yet — run `sawabona db migrate` first, then re-run this script.';
    END IF;
END
$$;

--    The one DELETE the trail allows: rows past the retention window.
--    `sawabona_purge_audit_log(cutoff, max_rows)` runs as the table's owner,
--    deletes at most `max_rows` rows older than the cutoff, and NEVER a row
--    younger than 90 days whatever cutoff it is given; a NULL cutoff deletes
--    nothing. Installed by `sawabona db migrate`; the retention sweep calls it
--    in batches, and until it did the sweep was refused by the REVOKE above,
--    every six hours, so nothing in the audit log was ever pruned.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.proname = 'sawabona_purge_audit_log'
    ) THEN
        GRANT EXECUTE ON FUNCTION public.sawabona_purge_audit_log(TIMESTAMPTZ, INTEGER) TO sawabona_app;
    ELSE
        RAISE NOTICE 'sawabona_purge_audit_log() is not installed yet — run `sawabona db migrate` first, then re-run this script.';
    END IF;
END
$$;

-- 6. Same rule for tables that future migrations create. Otherwise the first
--    new table would be unreachable by the application and the service would
--    fall over on the next deploy.
--
--    Default privileges attach to the role that creates the object — the one
--    that runs migrations, hence the one running this script. Not necessarily
--    "postgres": at a hosting provider the admin account often has another
--    name, and the rule would then sit on a role that never creates anything.
DO $$
BEGIN
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
        'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sawabona_app',
        current_user);
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
        'GRANT USAGE, SELECT ON SEQUENCES TO sawabona_app',
        current_user);
END
$$;

-- 7. The boot check for the audit schema.
--
--    The application must never look into `audit` — that is what makes the
--    trail a trail, and nothing above grants it. But the server DOES have to
--    know at start-up whether that schema still matches the build it is
--    running, or a deploy that missed a migration serves 500s from the trigger
--    on the first write.
--
--    `sawabona_audit_schema_ok()` is how it asks without being told: owned by
--    the migration role, no arguments, `search_path` pinned, and it answers a
--    boolean. Not which object is absent — the application has no business
--    enumerating the shape of the log that watches it.
--
--    `CREATE FUNCTION` already grants EXECUTE to PUBLIC. This states it, so a
--    deployment that has tightened the default finds the line rather than a
--    server refusing to start with `permission denied for function`.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.proname = 'sawabona_audit_schema_ok'
    ) THEN
        GRANT EXECUTE ON FUNCTION public.sawabona_audit_schema_ok() TO sawabona_app;
    ELSE
        RAISE NOTICE 'sawabona_audit_schema_ok() is not installed yet — run `sawabona db migrate` first, then re-run this script.';
    END IF;
END
$$;

COMMIT;

-- Check. Expected: super = f, and 0 tables owned.
SELECT rolname, rolsuper AS super, rolcreatedb, rolcreaterole
  FROM pg_roles WHERE rolname = 'sawabona_app';

SELECT count(*) AS tables_owned
  FROM pg_tables WHERE schemaname = 'public' AND tableowner = 'sawabona_app';

-- And the two halves of the audit posture, together: the check answers, and the
-- table stays out of reach.
SELECT public.sawabona_audit_schema_ok() AS audit_schema_ok;

SELECT has_schema_privilege('sawabona_app', 'audit', 'USAGE') AS must_be_false;
