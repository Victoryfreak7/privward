# PrivWard — Deployment Guide

PrivWard supports three runtime modes: **local Docker Compose**, **Vercel frontend preview** (`apps/web`), and an **AWS staging/production Terraform baseline** (`infrastructure/terraform/`).

> **Important:** The `infrastructure/terraform/` directory is currently local scaffolding audited offline by Checkov `3.4.20`, **not** yet validated by `terraform validate` / `terraform plan` or deployed to AWS. Keep using local Docker Compose until you genuinely need a hosted API.

---

## 1. Local Docker Compose (`apps/api` + PostgreSQL 16)

Files: [docker-compose.yml](../docker-compose.yml), [.env.example](../.env.example), [apps/api/Dockerfile](../apps/api/Dockerfile).

```bash
cp .env.example .env
# Edit .env and set a strong random POSTGRES_PASSWORD before starting!
docker compose up --build
```

Key defaults:
- Both `postgres` (`5432`) and `api` (`8000`) bind strictly to **`127.0.0.1` loopback** (never `0.0.0.0`).
- `api` container runs as non-root UID `10001`, `read_only: true`, `/tmp` `tmpfs` (`64m,noexec,nosuid`), `cap_drop: [ALL]`, `no-new-privileges:true`.
- Build context is the **repo root (`.`)** so `apps/api/Dockerfile` can copy both `apps/api/` and `rules/dpdp/`. (`.dockerignore` excludes `apps/web`, `apps/api/tests`, and `**/.venv`.)
- `PRIVWARD_CORS_ORIGINS` defaults to `http://localhost:3000` (matches `npm run dev` in `apps/web/`).
- Optional webhook secret: pass `PRIVWARD_GITHUB_WEBHOOK_SECRET` into the `api` environment (otherwise `POST /api/v1/integrations/github/webhook` fails closed with `503`).

Health check:

```bash
curl -sS http://127.0.0.1:8000/health
```

---

## 2. Frontend on Vercel (`apps/web`)

- **Current live preview:** `https://privward.vercel.app` (deployed in **Offline Preview mode** — renders clearly labeled sample fixture data derived from `fixtures/` and `rules/dpdp/v2026.12/catalogue.yaml`).
- **Build settings:**
  - Root directory: `apps/web`
  - Build command: `npm run build` (`next build --webpack`)
  - Node version: `22` (matches `.github/workflows/ci.yml`'s `web-quality-and-build` job)
- **Environment variable (optional):**
  - `NEXT_PUBLIC_PRIVWARD_API_URL`: set **only** when connecting to a live HTTPS backend (`http://` allowed only for `localhost`/`127.0.0.1`).
  - Ensure the API's `PRIVWARD_CORS_ORIGINS` includes `https://privward.vercel.app` (exact origin, no trailing slash, no `*`).
- **Security note:** Bearer tokens entered in `/settings` are stored only in React state + tab-scoped `sessionStorage` (never `localStorage`, never committed).

---

## 3. AWS Staging & Production (`infrastructure/terraform/`, `ap-south-1` Mumbai)

> **Status:** Scaffolding complete & Checkov `3.4.20` passed (**`242 passed, 0 failed, 14 skipped`**). **`terraform fmt`, `validate`, `plan`, and `apply` have NOT been run yet** (`terraform` and `aws` CLIs are not installed in the authoring environment).

### Architecture Summary
- **Cost guardrail (`budget.tf`):** `aws_budgets_budget` alerts at 50%, 80%, 100% actual and 100% forecasted monthly spend.
- **Networking (`networking.tf`):** VPC across `ap-south-1a` & `ap-south-1b`, locked default SG, KMS-encrypted VPC Flow Logs, public subnets (ALB), private app subnets (ECS Fargate), private DB subnets (RDS), optional NAT Gateway (`enable_nat_gateway`), chained SGs (`ALB -> ECS:8000 -> RDS:5432`).
- **Encryption, Storage & Secrets (`storage_and_secrets.tf`):** Rotating customer-managed KMS key, private S3 reports bucket (SSE-KMS, Block Public Access, versioning, logging, 365-day lifecycle, HTTPS-only policy), dedicated S3 access-logs bucket (SSE-S3 `AES256` per AWS delivery requirement), and two **empty** Secrets Manager secret containers (`database_url`, `github_webhook_secret`) populated out-of-band.
- **Database (`database.tf`):** Private RDS PostgreSQL 16 (`db.t4g.micro` default, `gp3` KMS-encrypted, `rds.force_ssl=1`, IAM DB auth, enhanced monitoring, PG/upgrade logs, Performance Insights KMS-encrypted, `multi_az=true` in production).
- **Least-privilege IAM (`iam.tf`):** Separate roles for Flow Logs, RDS monitoring, ECS execution (ECR + logs + only the 2 API secret ARNs), and ECS task (S3 reports + `kms:ViaService = s3.ap-south-1.amazonaws.com`).
- **Compute (`compute.tf`):** Immutable KMS-encrypted scan-on-push ECR repo, 365-day KMS CloudWatch logs, ALB with HTTP→HTTPS 301 redirect & TLS 1.3 (`ELBSecurityPolicy-TLS13-1-2-2021-06`), ECS Fargate running `apps/api/Dockerfile` as UID `10001`, `readonlyRootFilesystem=true`, `drop=["ALL"]`, `assign_public_ip=false`, `PRIVWARD_AUTO_INIT_DB="false"`.

### Rough Monthly Cost Reality Check (`ap-south-1`, Verify Current Pricing!)

| Component | Rough Idle Estimate |
|---|---|
| NAT Gateway (`enable_nat_gateway = true`) | ~$32+/mo + data processing |
| Application Load Balancer | ~$16–20+/mo |
| RDS `db.t4g.micro` + 20 GiB `gp3` | ~$13–18+/mo (~2× for production Multi-AZ) |
| ECS Fargate (`0.5 vCPU / 1 GiB`, 1 task) | ~$15–20+/mo |
| KMS, CloudWatch (365-day logs), Secrets Manager, S3 | A few dollars/mo at low volume |

Run `terraform destroy` promptly after temporary staging tests (with `enable_deletion_protection = false` on non-prod only).

### Pre-Deploy Checklist (From `infrastructure/terraform/README.md`)
1. Install Terraform `>= 1.9.0` and run `terraform fmt -check -recursive`, `terraform init -backend=false`, and `terraform validate` (plus `terraform plan` after `aws login`).
2. Uncomment & provision the encrypted S3 remote state backend in `versions.tf` (`use_lockfile = true` requires Terraform `>= 1.10`).
3. Create an ACM TLS certificate in `ap-south-1` and push the `apps/api` Docker image to ECR using an **immutable commit-SHA tag** (never `latest`).
4. Run Alembic (`apps/api/alembic/versions/0001_initial_schema.py`) and apply `apps/api/migrations/001_postgres_rls.sql` + `002_app_role_template.sql` to create the least-privilege `privward_app` role; populate `privward-<env>/api/database-url` and `github-webhook-secret` out-of-band in Secrets Manager (`PRIVWARD_AUTO_INIT_DB` is forced `"false"`). *(Copy `alembic.ini`, `alembic/`, and `migrations/` into `apps/api/Dockerfile` if running migrations from the container.)*
5. Smoke-test `readonlyRootFilesystem = true` on first staging boot (`HOME=/tmp` in Dockerfile; Fargate lacks `linuxParameters.tmpfs`, so attach an empty ephemeral `volume` + `mountPoints` at `/tmp` if needed).
6. Confirm `terraform fmt -check -recursive` in CI (`database.tf:34-37` alignment was fixed; `iam.tf` lines adjacent to multiline `actions = [` remain to be verified by the `terraform` CLI on the first CI run).
7. Re-evaluate AWS WAFv2 (`CKV2_AWS_28` currently skipped) once public beta traffic justifies WAF cost.
8. Run Checkov after any `.tf` edit: `checkov -d infrastructure/terraform --framework terraform --skip-download --compact --quiet` (14 intentional inline skips documented in [infrastructure/terraform/README.md](../infrastructure/terraform/README.md)).

---

## 4. Scanner Container & GitHub Action (`Dockerfile` / `integrations/github-action/`)

The open-core CLI runs offline inside a hardened non-root container or GitHub-hosted runner (zero source code leaves the runner unless the user explicitly passes `--provider ... --confirm-send`):

```bash
docker build -t privward:local .
docker run --rm \
  --network=none --read-only --tmpfs /tmp:size=256m \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -v "${PWD}/fixtures/vulnerable-python:/workspace:ro" \
  -v "${PWD}/rules:/opt/privward/rules:ro" \
  privward:local scan /workspace \
    --rules-dir /opt/privward/rules/semgrep \
    --catalogue /opt/privward/rules/dpdp/v2026.12/catalogue.yaml \
    --format sarif --fail-on medium
```
