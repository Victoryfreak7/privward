-- PostgreSQL 16+ Row-Level Security (RLS) policies for PrivWard tenant isolation (Threat T13).
-- Apply ONLY on PostgreSQL AFTER running `alembic upgrade head`.
-- NOTE: SQLite does NOT support Row-Level Security and skips these scripts;
--       tenant isolation in SQLite relies on application-level `organization_id` scoping.
--
-- Column-type note:
--   SQLAlchemy defines `organization_id` as VARCHAR(36) for SQLite/Postgres portability.
--   Casting `organization_id::uuid` allows safe comparison against
--   `NULLIF(current_setting('app.current_org_id', true), '')::uuid` without failing with
--   "operator does not exist: character varying = uuid".
--
-- Fail-closed behavior:
--   When `app.current_org_id` is unset or empty, NULLIF returns NULL, so the predicate
--   evaluates to UNKNOWN (false) and returns zero rows / rejects writes.

BEGIN;

ALTER TABLE org_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_org_memberships ON org_memberships;
CREATE POLICY tenant_isolation_org_memberships ON org_memberships
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_api_tokens ON api_tokens;
CREATE POLICY tenant_isolation_api_tokens ON api_tokens
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_user_sessions ON user_sessions;
CREATE POLICY tenant_isolation_user_sessions ON user_sessions
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE github_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE github_installations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_github_installations ON github_installations;
CREATE POLICY tenant_isolation_github_installations ON github_installations
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE repositories FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_repositories ON repositories;
CREATE POLICY tenant_isolation_repositories ON repositories
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE scan_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_scan_runs ON scan_runs;
CREATE POLICY tenant_isolation_scan_runs ON scan_runs
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE security_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_security_findings ON security_findings;
CREATE POLICY tenant_isolation_security_findings ON security_findings
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE remediation_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE remediation_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_remediation_attempts ON remediation_attempts;
CREATE POLICY tenant_isolation_remediation_attempts ON remediation_attempts
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_audit_events ON audit_events;
CREATE POLICY tenant_isolation_audit_events ON audit_events
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

ALTER TABLE subscription_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_plans FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_subscription_plans ON subscription_plans;
CREATE POLICY tenant_isolation_subscription_plans ON subscription_plans
    USING (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

COMMIT;
