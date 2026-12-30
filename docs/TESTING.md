# PrivWard — Testing & Verification Guide

All checks below mirror `.github/workflows/ci.yml` (verified **5/5 jobs green** on `main` @ `2528c2d`, GitHub Actions run **`52737516196`**).

---

## 1. Scanner CLI & Rules (`packages/scanner/`)

Requires Python `3.12` via `uv` and pinned scanner binaries (`bash scripts/install_tools.sh`).

```bash
cd packages/scanner
uv sync --frozen --dev
uv run --offline ruff check . ../../scripts/eval_fixtures.py
uv run --offline mypy
uvx pip-audit --strict -r <(uv export --frozen --no-hashes --no-dev --no-emit-project)
uv run --offline pytest -v
```

Latest verified result (uncommitted working tree ahead of `2528c2d`): **`74 passed`**, `ruff` clean, `mypy` clean (`42` source files) — includes `+6` `PW006-06` code-to-inventory drift tests and `+1` `PW003` positive/negative test (`67` at `2528c2d`).

### Synthetic Fixture Evaluation Harness (NOT Real-World Accuracy!)

```bash
cd packages/scanner
uv run --offline python ../../scripts/eval_fixtures.py
```

Measures `PW001`–`PW003` against `fixtures/expected_findings.yaml` (`vulnerable-python`, `secure-python`, `vulnerable-nextjs`, `secure-nextjs`). `PW006` missing-config advisories are counted separately so they are never conflated with code-rule false positives.

Latest verified result (synthetic only): **`13 TP / 0 FP / 0 FN`**, `precision=1.0`, `recall=1.0`, `f1=1.0`, `exact_line_accuracy=1.0`, `1,564 ms`, `34.44 MiB` RSS.

> **Do not treat synthetic fixture metrics as real-world precision or recall.** See [docs/EVALUATION.md](EVALUATION.md) for:
> - **In-sample 8-repo OSS benchmark** (`1,592` files): `PW001` `2/6 (33.3%)` → `2/2 (100.0%)` after tuning (`-4 FPs`, `0 TPs lost`).
> - **Out-of-sample 5-repo unseen corpus** (`2,825` files): `PW001`–`PW003` `0` hits pre-gap-closure; `PW004` Checkov staging `286,482 ms → 86,632 ms` (`3.31×`), deduped `532 → 51` (`-90.4%`).
> - **Gap-closure 13-repo re-check** (`4,417` files): `PW001` `3/3`, `PW002` `3/5` (`3/3` prod, 2 test mocks downgraded to `info`/`low`), `PW003` `0`, `PW005` `30/30` redacted. **Recall/F1 cannot be computed on unlabeled OSS repos.**

### End-to-End Offline Demo Smoke Check

```bash
bash -n scripts/run_demo.sh
bash scripts/run_demo.sh
```

Copies `fixtures/vulnerable-python` into `mktemp -d` (never mutates `fixtures/`), runs `privward rules list`, exports JSON/SARIF/Markdown, prints the dry-run nonce-fenced prompt preview, validates a unified diff via `--patch-file`, and asserts `verified_resolved`.

---

## 2. SaaS Backend API (`apps/api/`)

```bash
cd apps/api
uv sync --frozen --dev
uv run --offline ruff check .
uv run --offline mypy
uvx pip-audit --strict -r <(uv export --frozen --no-hashes --no-dev --no-emit-project)
uv run --offline pytest -v
```

Latest verified result (uncommitted working tree ahead of `2528c2d`): **`24 passed, 1 warning`** (Starlette `httpx2` deprecation warning from `TestClient`; `19` at `2528c2d` + `5` new tests in `tests/test_migrations_auth_and_draft_pr.py`), `ruff` clean, `mypy --strict` clean (`37` source files).

Coverage includes: fail-closed `401` auth, RBAC `403`, cross-tenant IDOR `404` / empty lists, SHA-256-only `api_tokens` / `user_sessions` / `oauth_states` DB checks, strict CORS `urlparse` checks, `PW005` redaction enforcement, `Content-Length` + chunked `413` body limits, HMAC-SHA256 GitHub webhook `503`/`401`/`200`, `pending_github_installations` isolation, unified diff traversal rejection, owner/admin review RBAC, `repr=False` secret checks, audit logs, real `2026.12.1` DPDP catalogue responses, **Alembic `upgrade head` / `downgrade base` parity on temp SQLite**, **Postgres RLS/role SQL sanity**, **session auth/expiry/logout**, **fail-closed GitHub OAuth `503`/`400`/replay/`501`**, and **draft-PR preview RBAC/gates**.

---

## 3. SaaS Frontend (`apps/web/`)

```bash
cd apps/web
npm ci
npm run lint
npm run typecheck   # npx tsc --noEmit
npm run build       # next build --webpack
```

Latest verified result (uncommitted working tree ahead of `2528c2d`): ESLint clean (0 errors, 0 warnings), `tsc --noEmit` clean, all **9 Next.js routes** compiled & prerendered (`/`, `/_not-found`, `/dashboard`, `/findings`, `/findings/[id]`, `/login`, `/remediations`, `/repositories`, `/settings`, plus `error.tsx`/`global-error.tsx`/`loading.tsx` resilience boundaries and `12,000 ms` fetch timeout).

---

## 4. Containers, Terraform IaC & Secret Self-Scans

```bash
# Docker Compose config & API image build (repo root context)
POSTGRES_PASSWORD=ci-placeholder docker compose config --quiet
docker build -f apps/api/Dockerfile -t privward-api:ci .

# Hardened offline scanner container smoke test (run in CI `docker-hardened-smoke`)
docker build -t privward:ci .
docker run --rm --network=none --read-only --tmpfs /tmp:size=256m \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -v "${PWD}/fixtures/vulnerable-python:/workspace:ro" \
  -v "${PWD}/rules:/opt/privward/rules:ro" \
  privward:ci scan /workspace \
    --rules-dir /opt/privward/rules/semgrep \
    --catalogue /opt/privward/rules/dpdp/v2026.12/catalogue.yaml \
    --format sarif --fail-on medium
# Expected exit code: 1 (SARIF 2.1.0 with >=6 results)

# Terraform offline Checkov scan (local baseline; terraform CLI not yet installed locally)
checkov -d infrastructure/terraform --framework terraform --skip-download --compact --quiet
# Latest result: Passed checks: 242, Failed checks: 0, Skipped checks: 14

# Secret self-scan (must print "no leaks found")
gitleaks git . --no-banner --redact=100 --exit-code 1
gitleaks dir <path> --no-banner --redact
```

---

## 5. CI Workflow Jobs (`.github/workflows/ci.yml`)

*(5 jobs green at `2528c2d` run `52737516196`; 6th job `terraform-validate-and-checkov` added in local working tree — `yaml.safe_load` valid, 12/12 actions 40-char SHA-pinned.)*

| Job | Scope | Key Security Constraints |
|---|---|---|
| `quality-and-unit` | `packages/scanner` lint, `mypy`, `pip-audit`, `pytest` | `pull_request` only, `contents: read`, SHA-pinned actions |
| `integration-and-eval` | SHA-verified tool install, full `pytest`, `eval_fixtures.py`, `gitleaks git` | Pins Opengrep `v2.2.0`, Gitleaks `8.30.1`, Checkov `3.4.20` |
| `api-quality-and-tests` | `apps/api` lint, `mypy`, `pip-audit`, `pytest`, Compose config & Docker build | Repo-root build context `.` |
| `web-quality-and-build` | `apps/web` `npm ci`, `lint`, `tsc`, `build` | Node `22`, SHA-pinned `actions/setup-node` |
| `terraform-validate-and-checkov` *(new locally)* | `terraform fmt -check -recursive`, `init -backend=false`, `validate`, `checkov` | `hashicorp/setup-terraform` `v4.0.1` (`dfe3c3f8...`), TF `1.17.3`, Checkov `3.4.20` |
| `docker-hardened-smoke` | Hardened `privward:ci` scan on `vulnerable-python` (`exit 1`) & `secure-python` (`exit 0`) | `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges` |
