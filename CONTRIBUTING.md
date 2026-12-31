# Contributing to PrivWard

Thank you for helping improve PrivWard! PrivWard is licensed under **Apache-2.0** ([LICENSE](LICENSE)).

> **Scope & Legal Reminder:** PrivWard is a developer privacy-engineering and security tool — **not** legal advice or DPDP compliance certification. Do not add claims promising "100% DPDP compliance" or hardcode legal interpretations inside scanner Python/Semgrep files.

---

## 1. Local Development Setup

- **Python `3.12`** pinned via [`uv`](https://docs.astral.sh/uv/) (do not use system Python 3.14/3.15 — Checkov targets 3.10–3.13).
- **Scanner engines:** `bash scripts/install_tools.sh` (installs SHA-256-verified Opengrep `v2.2.0`, Gitleaks `8.30.1`, and Checkov `3.4.20` into `~/.local/bin`).
- **Node.js `22+`** for `apps/web` (Next.js 16 + React 19 + Tailwind CSS v4).
- **Packages:**
  - `packages/scanner/` — offline CLI, adapters, DPDP rule mapper, AI remediation, patch validator
  - `apps/api/` — Phase 5 FastAPI + SQLAlchemy 2.x multi-tenant backend
  - `apps/web/` — Next.js App Router developer dashboard
  - `rules/semgrep/` — technical detectors (Opengrep/Semgrep YAML, 100% original Apache-2.0)
  - `rules/dpdp/` — versioned statutory engineering catalogue & verified primary sources ledger
  - `infrastructure/terraform/` — AWS `ap-south-1` staging/prod scaffolding

---

## 2. Core Engineering & Security Rules (PR Blockers)

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before modifying scanners, AI prompts, diff handling, auth, or CI. Every PR must preserve:

1. **Subprocess & path safety (`T01`, `T02`):** Always `subprocess.run(..., shell=False)`. Validate paths with `resolve(strict=True)` and `is_relative_to(repo_root)`. Reject symlinks outside repo root. Use `yaml.safe_load` only.
2. **Redaction & zero secret leaks (`T04`):** Scrub secrets and verified Indian PII before stdout, JSON, SARIF, Markdown, DB storage, or LLM calls. In unit tests, assemble synthetic token-shaped strings dynamically (e.g., `"ghp_" + "..."`) and pass `--redact` when running `gitleaks`. Put `repr=False` on secret config fields.
3. **Separation of concerns (`T12`):** Never put statutory citations or legal conclusions inside `rules/semgrep/*.yaml` or Python detectors. Update `rules/dpdp/v2026.12/catalogue.yaml` and link only primary sources recorded in `rules/dpdp/sources.yaml`. Keep `last_legal_review_date: null` until qualified Indian counsel signs off.
4. **Prompt injection & patch isolation (`T05`, `T07`, `T09`, `T15`):** Repo content is untrusted input — keep random-nonce XML fencing, dry-run consent (`--confirm-send`), pure-Python single-file diff validation, and **no auto-merge ever**.
5. **Multi-tenant fail-closed API (`T13`, `T14`):** Scope every query by authenticated `organization_id`, return `404` on cross-tenant UUID lookups (never leak existence with `403`), store only SHA-256 token digests, write an `AuditEvent` on every tenant mutation, and keep `extra="forbid"` on Pydantic schemas.
6. **Frontend safety:** TypeScript `strict: true`, zero `dangerouslySetInnerHTML`, zero `localStorage` tokens (`sessionStorage` only), explicit **Offline Preview** labeling when disconnected from a live API.
7. **Supply chain & CI (`T10`, `T11`):** Use `pull_request` (never `pull_request_target`), least-privilege `permissions: contents: read`, and full **40-character commit SHAs** for third-party GitHub Actions (verified live, never guessed).
8. **Honest benchmarking:** Always distinguish **synthetic fixtures** (`fixtures/`), **in-sample OSS tuning**, and **out-of-sample unseen repos**. Never fabricate recall/F1 on unlabeled OSS repos or SHA-256 checksums.

---

## 3. Running Checks Before Opening a PR

See [docs/TESTING.md](docs/TESTING.md) for the exact CI-equivalent commands:
- **Scanner:** `cd packages/scanner && uv run --offline ruff check . ../../scripts/eval_fixtures.py && uv run --offline mypy && uv run --offline pytest -v && uv run --offline python ../../scripts/eval_fixtures.py`
- **API:** `cd apps/api && uv run --offline ruff check . && uv run --offline mypy && uv run --offline pytest -v`
- **Web:** `cd apps/web && npm run lint && npm run typecheck && npm run build`
- **Secrets:** `gitleaks git . --no-banner --redact=100 --exit-code 1`
- **IaC (if touching `.tf`):** `checkov -d infrastructure/terraform --framework terraform --skip-download --compact --quiet`

Keep PRs focused and scoped to one logical change. Update [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]` for user-visible changes.

---

## 4. Security Vulnerabilities

Do **not** open public GitHub issues for security bugs or real leaked secrets. Follow [SECURITY.md](SECURITY.md).
