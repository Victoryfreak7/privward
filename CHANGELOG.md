# Changelog

All notable changes to **PrivWard** are documented here, grounded strictly in Git history (`main` @ `2528c2d`).

---

## [Unreleased]

- **Added (`packages/scanner/`, `rules/semgrep/pw003_analytics.yaml`, `docs/EVALUATION.md` §10):** Implemented **`PW006-06` code-to-inventory drift check** (detecting undeclared `posthog`, `mixpanel`, `segment`, `amplitude`, `clevertap`, and `sentry` imports/runtime deps against `.privward.yaml`, `applicability_status: needs_manual_review`), narrow `PW003` rules (`PW003-JS-SENTRY-REPLAY-UNMASKED`, `PW003-JS-MIXPANEL-IGNORE-DNT`, `posthog.identify`), and deferred cross-file taint note. Suite now **`74 passed`** (`mypy` clean, `42` files; synthetic `eval_fixtures.py`: `13 TP / 0 FP / 0 FN`, `1,564 ms`, `34.44 MiB` RSS).
- **Added (`infrastructure/terraform/` + CI):** AWS `ap-south-1` staging/production baseline (Checkov `3.4.20`: `242 passed, 0 failed, 14 skipped`; `database.tf:34-37` alignment fixed; `terraform` CLI not yet installed locally) and 6th CI job `terraform-validate-and-checkov` (`hashicorp/setup-terraform` `v4.0.1` @ `dfe3c3f8...`, Terraform `1.17.3`, Checkov `3.4.20`) in `.github/workflows/ci.yml`, plus expanded `infrastructure/terraform/README.md`.
- **Added (`apps/api/`):** Alembic migrations (`alembic==1.20.1`, `0001_initial_schema.py` covering 15 tables), PostgreSQL 16+ RLS & least-privilege `privward_app` SQL templates (`apps/api/migrations/`), `user_sessions`/`oauth_states` tables, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout`, fail-closed `GET /api/v1/auth/github/{status,start,callback}` (`503`/`400`/`501`), and `POST /api/v1/remediations/{attempt_id}/draft-pr-preview` (`owner|admin`, `draft: true`, `auto_merge_allowed: false`, `external_api_called: false`). Suite now **`24 passed, 1 warning`** (`mypy --strict` clean, `37` files).
- **Added (`apps/web/`):** `/login` page (wired to `/api/v1/auth/github/{status,start}` with honest disabled fallback), App Router resilience files (`error.tsx`, `global-error.tsx`, `not-found.tsx`, `loading.tsx`), `12,000 ms` API request timeout, safe HTTP security headers in `next.config.ts`, and read-only GitHub App status card on `/repositories` (**`9/9` routes built**).
- **Added (docs):** `docs/DATABASE_SCHEMA.md`, `docs/API.md`, `docs/DEPLOYMENT.md`, `docs/TESTING.md`, `docs/CONTRIBUTING.md`, `CHANGELOG.md`, and refreshed `docs/DEMO_AND_LAUNCH.md`.

---

## `2528c2d` — 2026-12-30 — Verified Primary DPDP Sources & Rule 14
- Downloaded all **7 official MeitY PDFs** and recorded SHA-256 checksums in `rules/dpdp/sources.yaml` (Act No. 22 of 2023, `G.S.R. 843(E)`, `844(E)`, `845(E)`, `846(E)`, editorial corrigenda `G.S.R. 892(E)`, and `S.O. 5458(E)`).
- Verified **Rules 6, 7, 8, and 14 (Section 12)** verbatim against `G.S.R. 846(E)` English text (`docs/RULE_CATALOGUE.md`, `rules/dpdp/v2026.12/catalogue.yaml`); `last_legal_review_date` remains `null` pending qualified Indian counsel sign-off.
- Refreshed `README.md`.
- CI run **`52737516196`**: **5/5 jobs green**.

## `640dbcd` — 2026-12-29 — `PW004` Deduplication, `PW002` Test Downgrade, Live Web Wiring & CI
- Deduplicated Checkov `--directory` caller-expanded `PW004` hits by `(check_id, file_path, start_line, end_line)` (`532 → 51`, `-90.4%`, `docs/EVALUATION.md` §9.5).
- Downgraded `PW002` matches in test files (`*.test.*`, `*.spec.*`, `tests/`, `__tests__/`, `test/`) to `info`/`low` while keeping them visible.
- Scanner suite grew to **67 passing `pytest` tests** (`eval_fixtures.py`: `13 TP / 0 FP / 0 FN`, `1,307 ms`).
- Wired live `/api/v1/remediations` and `/api/v1/integrations/github/status` endpoints into `apps/web/` (preserving Offline Preview fallback).
- Added `repr=False` to `Settings.github_webhook_secret` in `apps/api/app/core/config.py`.
- Added SHA-pinned `web-quality-and-build` job to `.github/workflows/ci.yml`.

## `50a1e13` — 2026-12-29 — Checkov 3.31× Staging Speedup, Gap Closures, Webhooks & Next.js Dashboard
- Replaced per-directory Checkov subprocesses with single symlink-free staged `--directory` invocation (`286,482 ms → 86,632 ms`, **`3.31×`** faster) and filtered `CKV_TF_1` inside example/test/fixture dirs (`18 → 0`).
- Added narrow `PW001-PY-LOG-OTP` (`fief` OTP log gap) and `PW002-JS-STORAGE-TOKEN` (`umami` / `full-stack-fastapi-template` auth-token browser storage gaps).
- Added HMAC-SHA256 GitHub App webhook receiver (`/api/v1/integrations/github/webhook`, `pending_github_installations`) and human-review remediation APIs (`/api/v1/remediations`, `owner/admin` review RBAC) to `apps/api/` (**19 passing `pytest` tests**).
- Built Phase 5 Next.js 16 + React 19 + Tailwind v4 developer dashboard under `apps/web/` (8 routes, deployed to `https://privward.vercel.app` in Offline Preview mode).
- Documented re-benchmark results in `docs/EVALUATION.md` §9 (**65 passing scanner tests**).

## `8da5612` — 2026-12-29 — API CI Job, `.dockerignore` Fix & Out-of-Sample Evaluation
- Added `api-quality-and-tests` job to `.github/workflows/ci.yml` and fixed legacy `apps` ignore in `.dockerignore` so repo-root `apps/api/Dockerfile` builds cleanly.
- Ran untouched out-of-sample evaluation across **5 unseen public GitHub repos** (`2,825` files, first real-world `PW004` Checkov test) in `docs/EVALUATION.md` §8.

## `034e340` — 2026-12-29 — 8-Repo OSS Evaluation, `PW001` Tuning, Demo Kit & Phase 5 API
- Added `docs/EVALUATION.md` (8 public repos, `1,592` files) and tuned `rules/semgrep/pw001_logs.yaml` (`len`/`.length` sanitizers + method-call guards: `2/6` `33.3%` → `2/2` `100.0%` in-sample; **63 passing scanner tests**).
- Fixed Rich markup stripping `[str, Any]` in `privward remediate` dry-run output.
- Added `scripts/run_demo.sh` and `docs/DEMO_AND_LAUNCH.md`.
- Added Phase 5 multi-tenant FastAPI backend (`apps/api/`), `docker-compose.yml`, and `.env.example` (SHA-256 token auth, RBAC, `404` anti-IDOR, strict `urlparse` CORS validation, pure-ASGI payload limits, **15 passing API tests**).

## `ca4aedc` — 2026-12-29 — Phase 4: BYO-Key AI Remediation & Isolated Patch Validator
- Added vendor-neutral BYO-key LLM abstraction (`openai`, `anthropic`, `gemini` stdlib HTTPS, `x-goog-api-key` header), random-nonce XML prompt-injection fencing, dry-run consent (`--confirm-send`), strict Pydantic JSON schema, pure-Python single-file diff validator, disposable temp workspace rescan loop, and `privward remediate` CLI (**62 passing tests**, CI run `52504126150`).

## `7dd779a` — 2026-12-29 — CI Fix
- Fixed `pip-audit` invocation flag in `.github/workflows/ci.yml` and installed Checkov without `sudo` in `scripts/install_tools.sh`.

## `f89afc3` — 2026-12-29 — Phases 2 & 3: DPDP Catalogue, `PW006`, Reporters, Docker, Action & CI
- Added versioned DPDP engineering rule catalogue (`rules/dpdp/v2026.12/catalogue.yaml`), `PW006` `.privward.yaml` validator, SARIF 2.1.0 & Markdown reporters, `scripts/eval_fixtures.py`, SHA-256-verified `scripts/install_tools.sh`, hardened non-root `Dockerfile`, Docker-based GitHub Action (`integrations/github-action/`), `.github/workflows/ci.yml`, and `SECURITY.md`.

## `4c86e1c` — 2026-12-29 — Phases 0 & 1: Architecture Docs & Core Scanner MVP
- Added planning/design suite (`PROJECT_PLAN.md`, `COMPETITIVE_ANALYSIS.md`, `TECH_STACK.md`, `ADR-001-scanner-engines.md`, `RULE_CATALOGUE.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `DEVELOPMENT_ROADMAP.md`), `LICENSE` (`Apache-2.0`), vulnerable/secure reference fixtures, repo discovery, normalized `Finding` schema, Verhoeff/PAN/mobile/secret redactor, `OpengrepAdapter` (`PW001`–`PW003`), `CheckovAdapter` (`PW004`), `GitleaksAdapter` (`PW005`), and Typer CLI.
