-- Least-privilege PostgreSQL application role template for PrivWard SaaS API.
-- Run as a DBA/migration admin on PostgreSQL 16+ — NEVER commit real passwords.
--
-- Example invocation via psql variable substitution (recommended with Secrets Manager):
--   psql "$ADMIN_DATABASE_URL" -v app_db="privward" -f apps/api/migrations/002_app_role_template.sql
--
-- Immediately set a rotated secret outside Git, e.g.:
--   ALTER ROLE privward_app WITH PASSWORD '<INJECT_FROM_SECRETS_MANAGER>';
--
-- NOTE: SQLite ignores PostgreSQL roles and RLS; keep migrations owned by a separate
--       admin/migration role and run the FastAPI app ONLY as `privward_app` (NOBYPASSRLS).

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'privward_app') THEN
        CREATE ROLE privward_app
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO privward_app;

-- Read/write data privileges only (no DDL, TRUNCATE, or ownership transfer).
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO privward_app;

-- Keep audit_events append-only for the runtime API role.
REVOKE UPDATE, DELETE ON TABLE audit_events FROM privward_app;

-- Read-only DPDP catalogue reference table at runtime.
REVOKE INSERT, UPDATE, DELETE ON TABLE dpdp_rule_definitions FROM privward_app;

-- Apply the same least-privilege defaults to future tables created by the migration owner.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO privward_app;

COMMIT;
