# PrivWard — AWS Infrastructure Baseline (Terraform)

> **Status:** Scaffolding complete & **Checkov `3.4.20`-audited offline** (`242 passed, 0 failed, 14 skipped`). A `terraform-validate-and-checkov` job is configured in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), though neither `terraform` nor `aws` CLI is installed locally.  
> **Not yet run locally:** `terraform fmt`, `terraform validate`, `terraform plan`, and `terraform apply`. **Do not treat Checkov passing as proof that `terraform fmt` or `terraform plan` succeeds.** Run `terraform fmt -check -recursive && terraform init -backend=false && terraform validate` once Terraform `>= 1.9.0` (or `>= 1.10.0` for `use_lockfile = true`) is available.

---

## 1. What Terraform Is & Why PrivWard Uses It

**Terraform** is an *Infrastructure as Code (IaC)* tool: instead of clicking through 40 AWS Console screens by hand (and forgetting a security checkbox or how to tear down paid servers), you declare your VPC, database, load balancer, KMS key, IAM roles, and cost budget in `.tf` files.

- **Repeatable:** Staging and production share the exact same blueprint (`environment = "staging" | "production"`).
- **Auditable:** Every firewall rule and IAM policy is version-controlled in Git and scanned by **Checkov / PrivWard `PW004`** *before* anything is created in AWS.
- **No accidental secret commits:** Database master password uses RDS `manage_master_user_password = true`, and app secrets (`DATABASE_URL`, `PRIVWARD_GITHUB_WEBHOOK_SECRET`) define empty Secrets Manager *containers* populated out-of-band.

---

## 2. What Gets Provisioned (`ap-south-1` Mumbai)

- **Cost guardrail (`budget.tf`):** `aws_budgets_budget` alerts at **50%, 80%, 100% actual** and **100% forecasted** monthly spend. Always review/deploy budgets *before* spinning up paid compute.
- **Networking (`networking.tf`):** VPC across 2 pinned AZs (`ap-south-1a`, `ap-south-1b`), locked default SG, VPC Flow Logs to KMS-encrypted CloudWatch, public subnets (ALB), private app subnets (ECS Fargate), private DB subnets (RDS), optional NAT Gateway (`enable_nat_gateway`), strict chained SGs (`ALB -> ECS:8000 -> RDS:5432`).
- **Encryption, Storage & Secrets (`storage_and_secrets.tf`):** Rotating customer-managed KMS key, private S3 reports bucket (SSE-KMS, Block Public Access, versioning, access logging, 365-day lifecycle, HTTPS-only policy), dedicated S3 access-logs bucket (SSE-S3 `AES256`, per AWS's S3 server access log delivery requirement), and two Secrets Manager secret containers.
- **Database (`database.tf`):** Private RDS PostgreSQL 16 (`db.t4g.micro` default, `gp3` KMS-encrypted, `rds.force_ssl = 1`, IAM DB auth enabled, enhanced monitoring, PG/upgrade log exports, Performance Insights KMS-encrypted, `multi_az = true` in production).
- **Least-Privilege IAM (`iam.tf`):** Separate roles for VPC Flow Logs, RDS Enhanced Monitoring, ECS Task Execution (ECR pull + logs + **only** the 2 API secret ARNs), and ECS Task (S3 reports bucket + `kms:ViaService = s3.ap-south-1.amazonaws.com` only).
- **Compute (`compute.tf`):** Immutable, KMS-encrypted, scan-on-push ECR repo; 365-day KMS-encrypted CloudWatch Log Group; ALB with HTTP→HTTPS 301 redirect, TLS 1.3 policy (`ELBSecurityPolicy-TLS13-1-2-2021-06`), invalid-header dropping, deletion protection, and access logs; ECS Fargate service running `apps/api/Dockerfile` as UID `10001`, `readonlyRootFilesystem = true`, `drop = ["ALL"]`, `assign_public_ip = false`, circuit breaker rollback, and env vars aligned with [config.py](../../apps/api/app/core/config.py).

---

## 3. Rough Cost Reality Check (Do Not Leave Running Idle!)

As a student/early builder, **keep using local Docker Compose** until you actually need a live hosted URL. Approximate Mumbai (`ap-south-1`) always-on costs for this topology (*verify exact current rates in the AWS Pricing Calculator before deploying*):

- NAT Gateway (`enable_nat_gateway = true`): ~$32+/mo plus data processing
- Application Load Balancer: ~$16–20+/mo
- RDS `db.t4g.micro` single-AZ + 20 GiB `gp3`: ~$13–18+/mo (roughly 2× in production Multi-AZ)
- ECS Fargate `0.5 vCPU / 1 GiB` (1 task): ~$15–20+/mo
- KMS, CloudWatch (365-day retention), Secrets Manager, S3: a few dollars/mo at low volume

Set `budget_limit_usd` conservatively, and run `terraform destroy` promptly after temporary staging tests (with `enable_deletion_protection = false` on non-prod only).

---

## 4. How to Validate & Use (Once Terraform & AWS CLI Are Installed)

```bash
cd infrastructure/terraform
cp terraform.tfvars.example terraform.tfvars   # fill in real values (git-ignored)
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
# Authenticate via `aws login` / IAM SSO before planning or applying:
terraform init
terraform plan
```

### Offline Security Checks Already Run

```bash
checkov -d infrastructure/terraform --framework terraform --skip-download --compact --quiet
# Result (2026-12-30): Passed checks: 242, Failed checks: 0, Skipped checks: 14

uv run --offline --directory packages/scanner privward scan ../../infrastructure/terraform
```

### Intentional Inline Checkov Skips (14 resource checks)

| Check ID | Resource(s) | Reason |
|---|---|---|
| `CKV_AWS_260` | `aws_security_group.alb` | Public port 80 open solely for immediate HTTP→HTTPS 301 redirect |
| `CKV_AWS_109`, `CKV_AWS_111`, `CKV_AWS_356` | `aws_iam_policy_document.kms_platform` | In a KMS *key policy*, `Resource = "*"` is required by AWS and strictly means this single key |
| `CKV_AWS_145` | `aws_s3_bucket.access_logs` | AWS S3 server access log delivery requires SSE-S3 (`AES256`), not SSE-KMS |
| `CKV_AWS_18` | `aws_s3_bucket.access_logs` | Dedicated access-logs bucket itself |
| `CKV_AWS_144` (×2) | `access_logs`, `reports` | Single-region `ap-south-1` residency by design for MVP |
| `CKV2_AWS_62` (×2) | `access_logs`, `reports` | No S3 event notification consumer in MVP control plane |
| `CKV2_AWS_57` (×2) | `database_url`, `github_webhook_secret` | Rotation Lambda deferred; webhook secret must stay synced with GitHub App settings |
| `CKV_AWS_157` | `aws_db_instance.postgres` | Auto-enabled when `environment = "production"`; single-AZ in staging |
| `CKV2_AWS_28` | `aws_lb.api` | WAFv2 deferred until public beta traffic justifies monthly WAF cost |

---

## 5. Known Pre-Production Gaps Before First Deploy

1. **Terraform CLI validation pending:** CI now defines `terraform-validate-and-checkov` in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (running `terraform fmt -check -recursive`, `terraform init -backend=false -input=false`, `terraform validate`, and pinned `checkov==3.4.20`). The `database.tf:34-37` alignment issue spotted during review has been fixed; confirm full `terraform fmt -check -recursive` and `terraform validate` pass on the first CI run. Also note `aws_s3_bucket_lifecycle_configuration` rules omit `filter {}`, which triggers deprecation warnings in AWS provider `~> 5.80`, and confirm RDS `engine_version = "16.4"` is still offered in `ap-south-1`.
2. **Remote S3 state backend:** Uncomment and bootstrap the encrypted, versioned S3 backend in `versions.tf` before team or production applies (`use_lockfile = true` requires Terraform `>= 1.10`; older `1.9.x` needs a DynamoDB lock table). Keep `Block Public Access` enabled on the state bucket, and continue populating secret values out-of-band so credentials never enter `terraform.tfstate`.
3. **ACM TLS certificate in `ap-south-1`:** Provision (or request via DNS validation) an ACM certificate **in `ap-south-1`** — ALB HTTPS listeners cannot use `us-east-1` CloudFront certs — and pass its ARN via `acm_certificate_arn` in `terraform.tfvars`.
4. **ECR commit-SHA image push & out-of-band secrets:** Push `apps/api` Docker image to the created immutable ECR repository (`ecr_repository_url`) tagged with a Git commit SHA (never `latest`; `variables.tf` rejects `"latest"` and empty strings), and set `container_image_tag` to that SHA. Populate both Secrets Manager containers (`privward-<env>/api/database-url` and `privward-<env>/api/github-webhook-secret`) *before* scaling `api_desired_count >= 1`, or ECS tasks will fail to initialize secrets.
5. **Database bootstrap & migrations:** `PRIVWARD_AUTO_INIT_DB` is forced `"false"`; run Alembic migrations against RDS and create a least-privilege PostgreSQL app role whose `postgresql+psycopg://` connection string is stored in `privward-<env>/api/database-url`.
6. **Fargate `readonlyRootFilesystem = true` `/tmp` check:** [apps/api/Dockerfile](../../apps/api/Dockerfile) sets `HOME=/tmp`, and [docker-compose.yml](../../docker-compose.yml) mounts a writable `tmpfs` at `/tmp`. Verify during first staging boot that Uvicorn/SQLAlchemy/Psycopg never writes to `/tmp`; because ECS Fargate does **not** support `linuxParameters.tmpfs`, if writes are needed add an empty ephemeral Fargate `volume` and a `mountPoints` entry at `/tmp` in `compute.tf`.
7. **NAT Gateway vs VPC endpoints:** If you set `enable_nat_gateway = false` to save `~$32+/mo`, private ECS tasks lose outbound HTTPS to ECR, CloudWatch Logs, Secrets Manager, and S3 unless you add Interface VPC endpoints (`ecr.api`, `ecr.dkr`, `logs`, `secretsmanager`) plus an S3 Gateway endpoint.
8. **Optional AWS WAFv2:** `aws_lb.api` intentionally skips `CKV2_AWS_28` to avoid recurring WAF charges before launch. Before public beta / enterprise traffic, attach a regional `aws_wafv2_web_acl` (AWS Managed Rules + rate-based rule) to `aws_lb.api` via `aws_wafv2_web_acl_association`.
9. **ALB access-log bucket policy check:** Verify during first apply in `ap-south-1` that ALB accepts the `logdelivery.elasticloadbalancing.amazonaws.com` service principal in `aws_s3_bucket_policy.access_logs`; if AWS requires the regional ELB account principal in your environment, use `arn:aws:iam::718504428378:root`.
