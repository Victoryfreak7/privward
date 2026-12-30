# PrivWard — SaaS API Reference (`apps/api/`)

> **Source of Truth:** [apps/api/app/main.py](../apps/api/app/main.py), `apps/api/app/api/v1/*.py`, and `apps/api/app/schemas/*.py`  
> **Version:** `0.1.0` · **Framework:** FastAPI + Pydantic v2 (`extra="forbid"`) + SQLAlchemy 2.x  
> **Legal Disclaimer:** Engineering tool only — **not** legal advice or DPDP compliance certification.

---

## 1. Security Defaults, Middleware & Error Handling

- **Fail-closed configuration (`app/core/config.py`):**
  - `PRIVWARD_AUTH_ENABLED=false` is rejected at startup.
  - `PRIVWARD_ENV=staging|production` rejects SQLite, wildcard CORS `*`, non-`https://` origins, and `PRIVWARD_ENABLE_DOCS=true`.
  - `PRIVWARD_CORS_ORIGINS` enforces exact `https://<host>[:port]` parsing via `urlparse` (`http://localhost[:port]` permitted only in `development`/`test`).
- **Response headers (`SecurityHeadersMiddleware`):** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (relaxed only for `/docs`/`/redoc`/`/openapi.json` when enabled), and `Cache-Control: no-store` on `/api/*`.
- **Body size limits (`RequestBodyLimitMiddleware`):** Enforced before JSON parsing on both `Content-Length` and chunked bodies (`413 Content Too Large`):
  - `POST /api/v1/scans`: `2 MiB` default (`PRIVWARD_API_MAX_SCAN_PAYLOAD_BYTES`, max `20 MiB`)
  - `POST /api/v1/integrations/github/webhook`: `1 MiB` default (`PRIVWARD_API_MAX_WEBHOOK_PAYLOAD_BYTES`, max `5 MiB`)
- **Sanitized errors:** `422` validation errors strip raw `input` values so malformed secrets/PII are never echoed back; unhandled `500` errors log only the exception class name and return `{"detail": "Internal server error."}`.
- **Cross-tenant anti-IDOR rule:** Every tenant query scopes strictly by `auth.organization_id`. Cross-tenant UUID lookups or attachments return **`404 Not Found`** (never `403`), preventing UUID probing.

---

## 2. Authentication & RBAC

Protected endpoints accept an HTTP Bearer **API token** (`api_tokens`) **or** server-side opaque **session token** (`user_sessions`):

```text
Authorization: Bearer <your-api-or-session-token>
```

Both are stored solely as SHA-256 hex digests and verified fail-closed with `hmac.compare_digest` (minimum length 12 chars, checks `revoked_at IS NULL`, `expires_at > now`, and `users.is_active = true`).

| Role | Read Org / Repos / Scans / Findings / Remediations / GitHub Status | Create Repos / Ingest Scans / Draft Remediations | Review Remediations & Draft PR Preview (`owner\|admin`) |
|---|---|---|---|
| `owner` | Yes | Yes | Yes |
| `admin` | Yes | Yes | Yes |
| `developer` | Yes | Yes | `403 Forbidden` |
| `viewer` | Yes | `403 Forbidden` | `403 Forbidden` |

---

## 3. Implemented Endpoints (Including Uncommitted Working Tree Ahead of `2528c2d`)

### Auth, Sessions & Fail-Closed GitHub OAuth

| Method & Path | Auth | Query Params / Behavior | Response & Notes |
|---|---|---|---|
| `GET /api/v1/auth/me` | Bearer (API or session token) | — | `200 AuthMeResponse` (`user_id`, `email`, `full_name`, `organization_id`, `role`, `auth_source`, `session_id`) |
| `POST /api/v1/auth/logout` | Bearer (**session token only**) | — | `200 {status: "logged_out", revoked: true}` + `auth.logout` `AuditEvent`. Rejects API tokens with **`400`** so CI keys aren't revoked accidentally. |
| `GET /api/v1/auth/github/status` | None | — | `200 {configured, provider: "github", mode: "oauth_code_state" \| "unconfigured"}` (never leaks client credentials) |
| `GET /api/v1/auth/github/start` | None | Requires `PRIVWARD_GITHUB_OAUTH_CLIENT_ID`, `PRIVWARD_GITHUB_OAUTH_CLIENT_SECRET` (`repr=False`), `PRIVWARD_GITHUB_OAUTH_REDIRECT_URI` (HTTPS-only in staging/prod) | `200 {authorization_url, expires_in_seconds: 600}` with single-use SHA-256-hashed CSRF `state` (`oauth_states`), or **`503`** if unconfigured |
| `GET /api/v1/auth/github/callback` | None | `code`, `state` | Fails closed: **`503`** unconfigured, **`400`** missing/invalid/expired/replayed `state`, **`501 Not Implemented`** after atomic state consumption (token exchange disabled; never creates fake users) |

### Health & Public Rule Catalogue

| Method & Path | Auth | Query Params / Body | Response |
|---|---|---|---|
| `GET /health` | None | — | `200 {"status": "ok", "database": "ok"}` or `503` if DB unreachable |
| `GET /api/v1/rules` | None (read-only) | `rule_id` (`^PW\d{3}$`), `commencement_status` | `200 DpdpCatalogueResponse` (`catalogue_version`, `entries`, `disclaimer`); `503` if YAML unreadable |

### Organizations & Repositories

| Method & Path | Auth / RBAC | Query Params / Body | Response & Notes |
|---|---|---|---|
| `GET /api/v1/organizations` | Bearer (`any role`) | — | `200 list[OrganizationResponse]` (caller's org only) |
| `GET /api/v1/repositories` | Bearer (`any role`) | `active` (bool), `limit` (`1..200`, def `50`), `offset` (`>=0`) | `200 PaginatedResponse[RepositoryResponse]` |
| `POST /api/v1/repositories` | `owner\|admin\|developer` | `{full_name, default_branch="main", github_installation_id?, active=true}` | `201 RepositoryResponse`; `404` if cross-tenant installation UUID; `409` duplicate; audits `repository.created` |

### Scans & Findings

| Method & Path | Auth / RBAC | Query Params / Body | Response & Notes |
|---|---|---|---|
| `POST /api/v1/scans` | `owner\|admin\|developer` | `{repository_id, commit_sha?, pr_number?, report: NormalizedScanReportInput}` | `201 ScanRunResponse`; **max `1000` findings** default (`422`); **`PW005` requires `evidence.redacted=true`** (`422`); `file_path` blocks `..` / absolute paths; discards `target_root`; recomputes `summary_counts` server-side; `404` cross-tenant `repository_id`; audits `scan.ingested` |
| `GET /api/v1/scans` | Bearer (`any role`) | `repository_id`, `status` (`queued\|running\|completed\|failed`), `limit`, `offset` | `200 PaginatedResponse[ScanRunResponse]` |
| `GET /api/v1/scans/{scan_id}` | Bearer (`any role`) | — | `200 ScanRunResponse` or `404` cross-tenant |
| `GET /api/v1/findings` | Bearer (`any role`) | `severity`, `confidence`, `rule_id` (`^PW\d{3}$`), `repo_id`, `status` (`open\|in_progress\|resolved\|accepted_risk\|false_positive`), `scan_run_id`, `limit`, `offset` | `200 PaginatedResponse[FindingResponse]` |
| `GET /api/v1/findings/{finding_id}` | Bearer (`any role`) | — | `200 FindingResponse` or `404` cross-tenant |

### Remediations (Human Review Only — Never Auto-Merges)

| Method & Path | Auth / RBAC | Query Params / Body | Response & Notes |
|---|---|---|---|
| `POST /api/v1/remediations` | `owner\|admin\|developer` | `{finding_id, llm_provider, model_name, proposed_diff, validation_report={}}` | `201 RemediationResponse` (`validation_status="pending_review"`, `human_review_required=true`, `auto_merge_allowed=false`). Rejects empty/NUL/binary/`..`/absolute/`.git/`/`.github/workflows/` diffs (`<=64,000` chars) & `validation_report` `>8,000` bytes; `404` cross-tenant; audits `remediation.created` |
| `GET /api/v1/remediations` | Bearer (`any role`) | `finding_id`, `validation_status`, `limit`, `offset` | `200 PaginatedResponse[RemediationResponse]` |
| `GET /api/v1/remediations/{attempt_id}` | Bearer (`any role`) | — | `200 RemediationResponse` or `404` cross-tenant |
| `POST /api/v1/remediations/{attempt_id}/review` | **`owner\|admin` only** | `{decision: "approved_for_manual_pr" \| "rejected", note? (<=1000)}` | `200 RemediationResponse` (records `reviewed_by_user_id` + review metadata); `403` for `developer`/`viewer`; `404` cross-tenant; audits `remediation.reviewed` |
| `POST /api/v1/remediations/{attempt_id}/draft-pr-preview` | **`owner\|admin` only** | — | Requires approved review decision **and** `validation_status == "verified_resolved"` (`409` otherwise); `403` dev/viewer; `404` cross-tenant. Returns `{draft: true, auto_merge_allowed: false, external_api_called: false, repository_full_name, base_branch, branch_name, title, body, diff}`; audits `remediation.draft_pr_preview_generated` (never calls GitHub write APIs!) |

### GitHub App Integration

| Method & Path | Auth / Headers | Body / Events | Response & Notes |
|---|---|---|---|
| `GET /api/v1/integrations/github/status` | Bearer (`any role`) | — | `200 {permission_mode: "read_only_default", items: [...]}` (caller org only) |
| `POST /api/v1/integrations/github/webhook` | `X-Hub-Signature-256` (`sha256=<hex>`) + `X-GitHub-Event` | `ping`, `installation` (`created\|deleted\|suspended`), `installation_repositories` (`added\|removed`) | Fails closed: **`503`** if `PRIVWARD_GITHUB_WEBHOOK_SECRET` unset, **`401`** if missing/bad HMAC (`hmac.compare_digest`), **`400`** missing event/bad JSON, **`413`** `>1 MiB`. Returns `pong` / `processed` / `unlinked` / `ignored`. Unlinked IDs persist in `pending_github_installations`; linked events write `AuditEvent`. |

---

## 4. Quick Example Requests

*(Replace `<api-url>` and `<bearer-token>` at runtime — never commit real tokens.)*

```bash
# Public health & rule catalogue
curl -sS "<api-url>/health"
curl -sS "<api-url>/api/v1/rules?rule_id=PW001"

# Register a repository and list open high-severity findings
curl -sS -X POST "<api-url>/api/v1/repositories" \
  -H "Authorization: Bearer <bearer-token>" \
  -H "Content-Type: application/json" \
  -d '{"full_name":"acme/billing-api","default_branch":"main"}'

curl -sS "<api-url>/api/v1/findings?severity=high&status=open&limit=20" \
  -H "Authorization: Bearer <bearer-token>"
```

---

## 5. Still Disabled / Not Yet Enabled

- **GitHub OAuth token exchange (`GET /api/v1/auth/github/callback`):** CSRF `state` generation, storage, and atomic replay protection are implemented, but final external token exchange returns `501 Not Implemented` fail-closed until full production OAuth binding is enabled.
- **Automated GitHub PR creation:** Intentionally unimplemented — `draft-pr-preview` builds a draft payload only (`external_api_called: false`, `auto_merge_allowed: false`).
