# PrivWard

> **Privacy and security checks that developers can actually fix.**  
> **Live UI preview:** https://privward.vercel.app *(Offline Preview mode until `apps/api` is hosted)*  
> **Status:** Phases 1–5 built & verified on CI (6/6 green on [run `52926193656`](https://github.com/Victoryfreak7/privward/actions/runs/52926193656)). AWS live deployment, live GitHub OAuth callback exchange, trademark clearance, and Indian counsel legal review remain pending.

> **Legal Disclaimer:** PrivWard is a developer privacy-engineering and security tool, **not** legal advice or a DPDP compliance certification product. All statutory mappings in `rules/dpdp/` are engineering review references pending review by qualified Indian counsel (`last_legal_review_date: null`).

---

## Repository Map (Where Everything Lives)

| Path | What's Inside | Entry Point / Guide |
|---|---|---|
| **`packages/scanner/`** | Offline multi-engine CLI (`PW001`–`PW006`), DPDP mapper, redactor, BYO-key AI remediation, isolated patch validator | [packages/scanner/README.md](packages/scanner/README.md) |
| **`apps/web/`** | Next.js dashboard & landing page (9 routes, dark/lime editorial UI, live API client + Offline Preview) | [apps/web/README.md](apps/web/README.md) |
| **`apps/api/`** | Multi-tenant FastAPI + SQLAlchemy backend, Alembic migrations, Postgres RLS/role SQL, auth/OAuth foundation, draft-PR preview | [apps/api/README.md](apps/api/README.md) |
| **`rules/`** | `semgrep/` (`PW001`–`PW003` YAML detectors) + `dpdp/` (`v2026.12` legal catalogue & SHA-256-verified MeitY `sources.yaml`) | [docs/RULE_CATALOGUE.md](docs/RULE_CATALOGUE.md) |
| **`infrastructure/terraform/`** | AWS `ap-south-1` IaC baseline (VPC, ALB, ECS Fargate, RDS PG 16, S3, KMS, Secrets Manager, Budgets) — TF validated & Checkov-clean | [infrastructure/terraform/README.md](infrastructure/terraform/README.md) |
| **`integrations/github-action/`** | Docker-based GitHub Action emitting SARIF 2.1.0 + configurable `fail-on` gate | `integrations/github-action/action.yml` |
| **`scripts/`** | `install_tools.sh` (SHA-256-pinned engines), `run_demo.sh` (2-min offline demo), `eval_fixtures.py` | [docs/DEMO_AND_LAUNCH.md](docs/DEMO_AND_LAUNCH.md) |
| **`fixtures/`** | Deliberately vulnerable & secure Python/Next.js/Terraform test repos | [docs/TESTING.md](docs/TESTING.md) |
| **`docs/`** | Architecture, API, DB schema, threat model, evaluation, deployment & planning docs | **[docs/README.md](docs/README.md)** |
| **Root files** | `README.md`, [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), [LICENSE](LICENSE), `docker-compose.yml`, `Dockerfile` | `.github/workflows/ci.yml` |

---

## What Works Today

- **Offline multi-engine scanner (`privward scan <path>`):**
  - `PW001` — Potential personal data exposure in logs (Python, JS/TS via Opengrep `--taint-intrafile`)
  - `PW002` — Potential personal data in browser storage (`localStorage` / `sessionStorage`)
  - `PW003` — Suspicious personal data flow to analytics/telemetry SDKs (`needs_runtime_check`, incl. Sentry Replay unmasked & Mixpanel `ignore_dnt`)
  - `PW004` — Insecure Terraform AWS S3/IAM configurations (Checkov `3.4.20`, offline, deduped)
  - `PW005` — Exposed secrets/credentials (Gitleaks `8.30.1`, `not_dpdp_specific`, redacted)
  - `PW006` — Privacy inventory validator (`.privward.yaml`) + `PW006-06` code-to-inventory analytics SDK drift check (advisory only)
- **Versioned DPDP Engineering Rule Catalogue (`privward rules list`):** `rules/dpdp/v2026.12/catalogue.yaml` decoupled from detectors; 7 primary MeitY PDFs SHA-256-verified in `rules/dpdp/sources.yaml` and Rule 14 verified verbatim for s.12 (`last_legal_review_date: null`).
- **Defense-in-depth redaction:** Verhoeff Aadhaar checksum, valid-holder-code PAN, `+91` mobiles, and full secret scrubbing before output.
- **Output formats:** `--format terminal|json|sarif|markdown` (`SARIF 2.1.0` for GitHub Code Scanning).
- **Opt-in AI Remediation (`privward remediate`):** BYO-key (`openai`, `anthropic`, `gemini`, stdlib HTTPS), random-nonce XML fencing, dry-run default (`--confirm-send`), pure-Python single-file diff validator, disposable temp copy, syntax check, and targeted before/after rescan. **Never auto-merges.**
- **SaaS API & Web Dashboard (Phase 5 MVP):** FastAPI + Alembic + Postgres RLS/role SQL + session auth / fail-closed GitHub OAuth (`503`/`400`/`501`) + draft-only PR preview endpoint (`draft: true`, `auto_merge_allowed: false`); Next.js dashboard live at https://privward.vercel.app.
- **6-Job CI Pipeline (`.github/workflows/ci.yml`):** Scanner unit/lint/typecheck, full integration + eval + `gitleaks git`, SaaS API + Compose/Docker build, SaaS web lint/typecheck/build, Terraform `fmt`/`validate` + Checkov, and hardened non-root container smoke test.

## Quick Start (Local)

Requires [`uv`](https://docs.astral.sh/uv/) (Python 3.12 pinned automatically) and Node.js 22+ for `apps/web`.

```bash
# Scanner CLI (offline)
bash scripts/install_tools.sh
cd packages/scanner && uv sync --dev
uv run privward rules list
uv run privward scan ../../fixtures/vulnerable-python

# Frontend dashboard (Offline Preview at http://localhost:3000)
cd apps/web && npm ci && npm run dev

# Backend API + Postgres 16 (local Docker Compose)
cp .env.example .env   # set POSTGRES_PASSWORD
docker compose up --build
```

## Known Limitations

- Single-file cross-function taint analysis (`--taint-intrafile`) is enabled; **cross-file taint tracking** is deferred.
- Gitleaks scans raw literals, not runtime string concatenation (`"ghp_" + "..."`).
- Qualified **Indian legal counsel review (`last_legal_review_date: null`)**, IP India trademark search (`PrivWard`, Classes 9 & 42), and registrar domain checks remain pending.
- Evaluation results are strictly split in [docs/EVALUATION.md](docs/EVALUATION.md) between synthetic fixtures, in-sample OSS tuning, and out-of-sample unseen repos.
- Managed hosted AI quotas, billing, live GitHub OAuth token exchange (`501` stub), and live AWS deployment are not yet active.
- Untrusted `test_command` hooks in `validate_patch()` must run inside a `--network=none` non-root container rather than directly on a developer host.

## Documentation

Browse the full grouped index at **[docs/README.md](docs/README.md)** — or jump straight to:
- [Demo & Launch Guide](docs/DEMO_AND_LAUNCH.md) · [Evaluation & Benchmarks](docs/EVALUATION.md) · [Testing](docs/TESTING.md)
- [Architecture](docs/ARCHITECTURE.md) · [API](docs/API.md) · [Database Schema](docs/DATABASE_SCHEMA.md) · [Deployment](docs/DEPLOYMENT.md)
- [DPDP Rule Catalogue](docs/RULE_CATALOGUE.md) · [Threat Model](docs/THREAT_MODEL.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)
