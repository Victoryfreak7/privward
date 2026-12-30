# Database Migrations & PostgreSQL RLS Scripts

- **Schema migrations (Alembic):** Run from `apps/api/`:
  ```bash
  DATABASE_URL=sqlite:///./privward_api.db uv run alembic upgrade head
  ```
  `alembic/env.py` reads `DATABASE_URL` from the environment and matches `app.db.models.Base`.
- **PostgreSQL 16+ defense-in-depth SQL (run manually by DBA after Alembic):**
  1. `001_postgres_rls.sql` — enables and forces Row-Level Security on all 10 tenant-owned tables
     using `organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid`.
  2. `002_app_role_template.sql` — creates the least-privilege `privward_app` role (`NOBYPASSRLS`,
     append-only `audit_events`, read-only `dpdp_rule_definitions`). Set its password exclusively
     from a secrets manager outside Git.
- **SQLite note:** Local tests and default SQLite mode do **not** support PostgreSQL RLS or roles;
  tenant isolation on SQLite relies on strict application-level `organization_id` query scoping.
