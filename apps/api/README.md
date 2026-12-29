# PrivWard Hosted SaaS API (`apps/api`)

Phase 5 modular-monolith backend vertical slice implementing multi-tenant storage and REST APIs
matching [`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) Section 7 and
[`docs/THREAT_MODEL.md`](../../docs/THREAT_MODEL.md) threats `T13` and `T14`.

> **Status:** Early vertical slice (local SQLite for tests, PostgreSQL 16 via Docker Compose).
> Hosted AI remediation execution, OAuth flows, Alembic migrations, and Postgres RLS policies
> are planned follow-ups — this service is **not yet production-ready** for public multi-tenant
> traffic.

## Key Security Controls

- **Fail-closed API token auth:** Bearer tokens are hashed with **SHA-256** (`api_tokens.hashed_token`).
  Plaintext tokens are never persisted or logged.
- **Strict tenant isolation (`T13`):** Every tenant query scopes by the authenticated
  `organization_id`. Cross-tenant lookups and scan attachments return `404 Not Found` so callers
  cannot enumerate another organization's UUIDs.
- **RBAC:** Enforces `owner | admin | developer | viewer`; `viewer` cannot register repositories
  or ingest scan reports (`403 Forbidden`).
- **Redacted ingestion guardrails:** `POST /api/v1/scans` enforces payload byte caps (`413`),
  finding count limits (`422`), strict Pydantic v2 `extra="forbid"` schemas, relative path checks,
  and rejects `PW005` findings where `evidence.redacted` is not `true`.
- **Audit trail:** Tenant mutations (`repository.created`, `scan.ingested`) record an
  `audit_events` row inside the same database transaction.
- **Hardened HTTP defaults:** Security headers middleware, sanitized validation error responses
  (no echoed raw input or tracebacks), and CORS locked to an explicit allowlist.

## Local Development (Python 3.12 + `uv`)

```bash
cd apps/api
uv sync --python 3.12
uv run pytest -v
uv run ruff check .
uv run mypy
uv run uvicorn app.main:app --reload
```

## Docker Compose (PostgreSQL 16 + API)

From the repository root:

```bash
cp .env.example .env
# Edit .env and set a strong POSTGRES_PASSWORD
docker compose up --build
```
