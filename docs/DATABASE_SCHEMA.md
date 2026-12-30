# PrivWard — SaaS Database Schema (`apps/api/`)

> **Source of Truth:** [apps/api/app/db/models.py](../apps/api/app/db/models.py) & [apps/api/app/db/session.py](../apps/api/app/db/session.py)  
> **ORM:** SQLAlchemy 2.x (`DeclarativeBase`, `JSONType = JSON().with_variant(JSONB(), "postgresql")`)  
> **Local Dev DB:** SQLite (`PRAGMA foreign_keys=ON` enabled on every connection)  
> **Staging / Production DB:** PostgreSQL 16 (`PRIVWARD_ENV=staging|production` explicitly rejects SQLite)

---

## 1. Multi-Tenant Design Guarantees

- **UUID string primary keys** (`String(36)`) on every table — never sequential integers, preventing enumeration attacks (`T13`).
- **Tenant-owned tables** carry a non-null, indexed `organization_id` FK referencing `organizations.id` with `ON DELETE CASCADE`.
- **No plaintext secrets stored:** `api_tokens.hashed_token` stores lowercase 64-char SHA-256 hex digests only; validated via `hmac.compare_digest`.
- **Unlinked webhook safety:** `pending_github_installations` isolates inbound GitHub App webhook events whose `installation_id` is not yet bound to an organization, keeping `github_installations.organization_id` strictly `NOT NULL`.
- **Timezone-aware timestamps:** All timestamp columns use `DateTime(timezone=True)`.

---

## 2. Entity-Relationship Overview

```mermaid
erDiagram
    organizations ||--o{ org_memberships : has
    users ||--o{ org_memberships : joins
    organizations ||--o{ api_tokens : scopes
    users ||--o{ api_tokens : owns
    organizations ||--o{ github_installations : links
    organizations ||--o{ repositories : owns
    github_installations ||--o{ repositories : backs
    organizations ||--o{ scan_runs : owns
    repositories ||--o{ scan_runs : triggers
    scan_runs ||--o{ security_findings : contains
    repositories ||--o{ security_findings : has
    organizations ||--o{ security_findings : scopes
    security_findings ||--o{ remediation_attempts : fixes
    users ||--o{ remediation_attempts : reviews
    organizations ||--o{ audit_events : records
    users ||--o{ audit_events : acts
    organizations ||--|| subscription_plans : subscribes
```

*(Standalone tables: `pending_github_installations`, `oauth_states`, and `dpdp_rule_definitions` have no tenant FK.)*

---

## 3. Implemented Tables (15 Models in `models.py`)

### Identity, Tenancy & Billing

| Table | Key Columns | Unique / Index Constraints | Notes |
|---|---|---|---|
| `organizations` | `id` (PK), `name`, `slug`, `created_at` | `slug` UNIQUE + INDEX | Root tenant boundary |
| `users` | `id` (PK), `email`, `github_user_id` (nullable), `full_name`, `is_active`, `created_at` | `email` UNIQUE + INDEX, `github_user_id` UNIQUE | No password hash column (token/session auth; OAuth token exchange still gated) |
| `org_memberships` | `id` (PK), `organization_id` (FK), `user_id` (FK), `role` (`owner\|admin\|developer\|viewer`), `created_at` | UNIQUE(`organization_id`, `user_id`), IDX `organization_id`, IDX `user_id` | Drives RBAC checks |
| `api_tokens` | `id` (PK), `organization_id` (FK), `user_id` (FK), `name`, `hashed_token` (`String(64)`), `expires_at`, `revoked_at`, `last_used_at`, `created_at` | `hashed_token` UNIQUE + INDEX, IDX `organization_id`, IDX `user_id` | SHA-256 digest only — never plaintext |
| `user_sessions` | `id` (PK), `organization_id` (FK), `user_id` (FK), `hashed_token` (`String(64)`), `auth_method` (default `session`), `expires_at`, `revoked_at`, `last_used_at`, `created_at` | `hashed_token` UNIQUE + INDEX, IDX `organization_id`, IDX `user_id` | Server-side opaque sessions; SHA-256 hash only |
| `oauth_states` | `id` (PK), `hashed_state` (`String(64)`), `provider` (default `github`), `expires_at`, `used_at`, `created_at` | `hashed_state` UNIQUE + INDEX | Single-use SHA-256-hashed CSRF state (600s TTL) |
| `subscription_plans` | `id` (PK), `organization_id` (FK), `tier` (`community\|starter\|team`), `monthly_ai_quota`, `ai_used_this_month`, `status`, `created_at` | `organization_id` UNIQUE + INDEX | One plan row per org |

### Integrations & Repositories

| Table | Key Columns | Unique / Index Constraints | Notes |
|---|---|---|---|
| `github_installations` | `id` (PK), `organization_id` (FK), `installation_id` (`BigInteger`), `permissions_snapshot` (`JSONType`), `created_at` | `installation_id` UNIQUE, IDX `organization_id` | Strictly org-bound |
| `pending_github_installations` | `id` (PK), `installation_id` (`BigInteger`), `account_login`, `status` (default `pending_link`), `permissions_snapshot` (`JSONType`), `created_at`, `updated_at` | `installation_id` UNIQUE | Holds unlinked webhook events without guessing tenant orgs |
| `repositories` | `id` (PK), `organization_id` (FK), `github_installation_id` (FK, `SET NULL`), `full_name`, `default_branch` (default `main`), `active`, `created_at` | UNIQUE(`organization_id`, `full_name`), IDX `organization_id`, IDX `github_installation_id` | `full_name` validated as `owner/repo` |

### Scans, Findings, Rules, Remediations & Audit

| Table | Key Columns | Unique / Index Constraints | Notes |
|---|---|---|---|
| `scan_runs` | `id` (PK), `organization_id` (FK), `repository_id` (FK), `client_scan_id`, `commit_sha`, `pr_number`, `status` (`queued\|running\|completed\|failed`), `scanner_version`, `catalogue_version`, `files_scanned`, `duration_ms`, `privacy_config_found`, `summary_counts` (`JSONType`), `started_at`, `completed_at` | IDX(`organization_id`, `repository_id`, `started_at`), IDX `organization_id`, IDX `repository_id` | Server recomputes `summary_counts`; client `target_root` is discarded |
| `security_findings` | `id` (PK), `organization_id` (FK), `scan_run_id` (FK), `repository_id` (FK), `scanner_finding_id`, `fingerprint` (`String(71)`), `rule_id` (`String(16)`), `sub_rule_id`, `source_engine`, `engine_rule_id`, `title`, `category`, `severity`, `confidence`, `file_path`, `start_line`, `end_line`, `start_column`, `end_column`, `symbol_context`, `redacted_evidence` (`Text`), `evidence_redacted` (`Boolean`), `explanation`, `potential_impact`, `suggested_remediation`, `legal_mappings_snapshot` (`JSONType`), `applicability_status`, `verification_status`, `remediation_status` (default `open`), `suppressed`, `suppression_reason`, `created_at` | IDX(`organization_id`, `severity`, `confidence`, `remediation_status`), plus single-column indexes on `organization_id`, `scan_run_id`, `repository_id`, `fingerprint`, `rule_id`, `severity`, `confidence`, `file_path`, `remediation_status` | `PW005` findings require `evidence_redacted=true` at API ingestion |
| `dpdp_rule_definitions` | `id` (PK), `dpdp_rule_id`, `catalogue_version`, `act_section`, `dpdp_rule`, `effective_date` (`Date`), `commencement_status`, `legal_certainty`, `payload` (`JSONType`) | UNIQUE(`dpdp_rule_id`, `catalogue_version`), IDX `dpdp_rule_id`, IDX `catalogue_version` | Schema defined; `/api/v1/rules` currently serves YAML directly from `rules/dpdp/v2026.12/catalogue.yaml` |
| `remediation_attempts` | `id` (PK), `organization_id` (FK), `finding_id` (FK), `llm_provider`, `model_name`, `proposed_diff` (`Text`), `validation_status`, `validation_report` (`JSONType`), `reviewed_by_user_id` (FK, `SET NULL`), `created_at` | IDX `organization_id`, IDX `finding_id` | Stores draft diffs & human review decision; never auto-merges |
| `audit_events` | `id` (PK), `organization_id` (FK), `actor_user_id` (FK, `SET NULL`), `action`, `resource_type`, `resource_id`, `metadata` (`JSONType`, mapped as `event_metadata` in Python), `created_at` | IDX(`organization_id`, `created_at`), IDX `organization_id`, IDX `actor_user_id`, IDX `action` | Written inside the same transaction as every tenant mutation |

---

## 4. Schema Initialization, Alembic Migrations & PostgreSQL RLS

### Current State (Uncommitted Working Tree Ahead of `2528c2d`)
- **Alembic (`alembic==1.20.1`):** `apps/api/alembic.ini`, `apps/api/alembic/env.py` (`render_as_batch=True` on SQLite), and `apps/api/alembic/versions/0001_initial_schema.py` cover all **15 ORM tables** (`upgrade()` and `downgrade()` verified in `pytest` on a temp SQLite DB).
- **PostgreSQL 16+ RLS & Role SQL (`apps/api/migrations/`):**
  - `001_postgres_rls.sql`: enables + forces RLS on all **10 tenant-owned tables** (`org_memberships`, `api_tokens`, `user_sessions`, `github_installations`, `repositories`, `scan_runs`, `security_findings`, `remediation_attempts`, `audit_events`, `subscription_plans`) with fail-closed `organization_id::uuid = NULLIF(current_setting('app.current_org_id', true), '')::uuid`.
  - `002_app_role_template.sql`: least-privilege `privward_app` role (`NOBYPASSRLS`, append-only `audit_events`, read-only `dpdp_rule_definitions`, zero hardcoded credentials).
  - `migrations/README.md`: SQLite skips Postgres RLS/roles and relies on application-level `organization_id` scoping.
- **Container note:** `apps/api/Dockerfile` currently copies only `pyproject.toml`, `README.md`, `app/`, and `rules/dpdp` — copy `alembic.ini`, `alembic/`, and `migrations/` before running migrations inside the container.
- Local dev / tests call `init_db(engine)` (`Base.metadata.create_all`) when `PRIVWARD_AUTO_INIT_DB=true`; `infrastructure/terraform/compute.tf` forces `PRIVWARD_AUTO_INIT_DB="false"`.
