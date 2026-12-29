# PrivWard — System Architecture (Modular Monolith)

> **Last Updated:** 2026-12-29  
> **Architecture Style:** **Modular Monolith** (Open-Core CLI/Action first; FastAPI + Postgres + Next.js SaaS layered cleanly in Phase 5). **No microservices, Kubernetes, or Kafka in MVP/Post-MVP.**

---

## 1. Architectural Principle: Separate Execution From Control Plane

The single most important architectural decision is keeping **scan execution** separate from **SaaS account management**:

- **Open-Core Data Plane (`packages/scanner` + `integrations/github-action`):** Runs *locally* or inside the *customer's GitHub Actions runner*. Source code never leaves the developer's machine or CI runner by default.
- **Hosted Control Plane (`apps/api` + `apps/web`, Post-MVP):** Receives only **normalized, redacted findings** (JSON/SARIF metadata), scan status, and org config — unless a customer explicitly opts in to sending minimal code snippets to an AI provider for remediation.

This directly addresses startup customers' #1 objection (*"I'm not uploading my private repo to a new SaaS startup"*) and radically shrinks our hosted blast radius.

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    DEV["Developer / Engineering Team"] --> REPO["Git Repository (Code + Terraform + .privward.yaml)"]
    REPO --> RUNNER["Local CLI or GitHub Actions Runner"]

    subgraph CORE["Open-Core Scanner Package (packages/scanner)"]
        RUNNER --> ORCH["Scanner Orchestrator"]
        ORCH --> DISC["Repo Discovery & Safe File Filter"]
        DISC --> SAST["SAST Adapter (Opengrep / Semgrep CE)"]
        DISC --> IAC["IaC Adapter (Checkov)"]
        DISC --> SEC["Secret Adapter (Gitleaks)"]
        DISC --> INV["PW006 Config Validator (.privward.yaml)"]

        SAST --> NORM["Finding Normalizer & Evidence Redactor"]
        IAC --> NORM
        SEC --> NORM
        INV --> NORM

        NORM --> DPDP["DPDP Rule Engine (rules/dpdp/ catalogue)"]
        DPDP --> RISK["Risk Prioritization & Deduplication"]
        RISK --> REP["Reporters (Terminal / JSON / SARIF 2.1.0 / Markdown)"]
    end

    RISK -. "Opt-in only (min context + BYO key)" .-> AI["AI Remediation Engine (LLM Abstraction)"]
    AI --> PVAL["Isolated Patch Validator (apply -> syntax -> tests -> rescan)"]
    PVAL --> PASS["Fix Preview (verified_resolved)"]
    PVAL --> FAIL["Validation Failure Report (reason + logs)"]
    PASS --> HUMAN["Human Review & Approval (Never Auto-Merge)"]

    REP --> GH["GitHub Code Scanning / PR Check"]
    REP -. "Post-MVP: redacted metadata only" .-> API["FastAPI SaaS Backend (apps/api)"]
    API -. "Post-MVP" .-> DB[("PostgreSQL (Multi-Tenant)")]
    API -. "Post-MVP" .-> WEB["Next.js Dashboard (apps/web)"]
```

---

## 3. Repository Structure (Target Monorepo)

We create folders **only when their phase begins** — no empty placeholder packages!

```text
privward/
├── docs/                          # Phase 0 (created now)
│   ├── PROJECT_PLAN.md
│   ├── ARCHITECTURE.md
│   ├── TECH_STACK.md
│   ├── RULE_CATALOGUE.md
│   ├── THREAT_MODEL.md
│   ├── DEVELOPMENT_ROADMAP.md
│   └── COMPETITIVE_ANALYSIS.md
│
├── packages/
│   └── scanner/                   # Phases 1–4 (MVP, pure Python + uv)
│       ├── pyproject.toml
│       ├── privward/
│       │   ├── cli/               # Typer commands (scan, rules, remediate)
│       │   ├── core/              # Orchestrator, repo discovery, config loader, exceptions
│       │   ├── scanners/          # Adapters: sast_adapter, checkov_adapter, gitleaks_adapter, pw006_validator
│       │   ├── rules/             # DPDP rule catalogue loader & validator
│       │   ├── findings/          # Pydantic Finding schema, normalizer, redactor, fingerprinting, risk scoring
│       │   ├── reporting/         # Terminal (Rich), JSON, SARIF 2.1.0, Markdown
│       │   ├── ai/                # Phase 4: LLM provider ABC, prompt builder, strict JSON parser
│       │   └── validation/        # Phase 4: Temp workspace, patch parser/applier, test runner, rescan comparer
│       └── tests/                 # Unit, adapter, schema, redaction, and precision/recall eval tests
│
├── rules/                         # Version-controlled, engine-separated rules
│   ├── semgrep/                   # Original PW001, PW002, PW003 YAML rules (Python/JS/TS)
│   ├── checkov/                   # Custom PW004 Terraform checks + Checkov ID mapping
│   ├── gitleaks/                  # PW005 allowlists & tuned Indian credential patterns
│   └── dpdp/                      # Versioned DPDP engineering catalogue (v2026.12/)
│
├── fixtures/                      # Phase 1: Deliberately vulnerable & secure test repos
│   ├── vulnerable-nextjs/
│   ├── secure-nextjs/
│   ├── vulnerable-python/
│   ├── secure-python/
│   └── terraform-examples/
│
├── integrations/
│   └── github-action/             # Phase 3: Dockerfile + action.yml + summary formatter
│
├── apps/                          # Phase 5 (Post-MVP — do NOT create in Phase 1!)
│   ├── api/                       # FastAPI + SQLAlchemy + Alembic + multi-tenant tests
│   └── web/                       # Next.js (App Router) + React + TypeScript
│
├── infrastructure/
│   └── terraform/                 # Phase 5+: AWS ECS Fargate, RDS, S3, Secrets Manager, VPC, Budgets
│
├── scripts/                       # Dev helpers (install_tools.sh, eval_fixtures.py)
├── .github/workflows/             # CI: pytest, ruff, mypy, pip-audit, Docker build, self-scan
├── pyproject.toml                 # Root workspace config (uv)
├── .env.example
├── .gitignore
├── README.md
├── SECURITY.md                    # Phase 1–6
└── CHANGELOG.md
```

---

## 4. Module Boundaries & Responsibilities

| Module | Phase | Responsibility | Must NOT Do |
|---|---|---|---|
| `core/discovery.py` | MVP | Walk repo safely (no symlink escapes!), respect `.gitignore` & size limits, classify file types | Execute repo code or import target modules |
| `core/config.py` | MVP | Parse `.privward.yaml` with Pydantic v2; merge safe defaults | Hardcode DPDP legal text |
| `scanners/*` | MVP | Invoke pinned engines via `subprocess.run(..., shell=False, timeout=...)`, parse raw JSON | Mutate repo files, emit unredacted secrets, attach legal claims |
| `findings/normalizer.py` | MVP | Convert raw engine hits → `Finding` Pydantic schema; run Verhoeff/context scoring; compute fingerprint | Call network APIs or LLMs |
| `findings/redactor.py` | MVP | Mask secret tokens & raw Aadhaar/PAN literals *before* storage, display, or AI calls | Leave raw values in `evidence.snippet` or logs |
| `rules/catalogue.py` | MVP | Load & validate `rules/dpdp/<version>/catalogue.yaml`; attach `legal_mappings` by `rule_id`/`sub_rule_id` | Invent legal provisions dynamically |
| `findings/prioritizer.py` | MVP | Rank findings by severity × confidence × data sensitivity × exposure (deterministic rules) | Suppress critical security findings silently |
| `reporting/*` | MVP | Render Terminal, JSON, SARIF 2.1.0, Markdown cleanly | Include unredacted secrets or invent compliance percentages |
| `ai/*` | MVP (Phase 4) | Build minimal-context redacted prompt (delimited untrusted data), call configured provider, parse strict JSON patch | Run shell commands, write directly to repo, fabricate DPDP rules |
| `validation/*` | MVP (Phase 4) | Create disposable temp copy, validate unified diff paths (no `../`), apply patch, run syntax + tests + targeted rescan, produce before/after diff report | Mount Docker socket, expose host env vars/secrets, auto-merge |

---

## 5. AI-Assisted Remediation & Fix Verification Flow (Phase 4)

```mermaid
sequenceDiagram
    participant Dev as Developer
    participant CLI as PrivWard CLI
    participant Red as Redactor & Context Slicer
    participant LLM as LLM Provider (BYO Key)
    participant Val as Isolated Patch Validator
    participant Scan as Targeted Rescanner

    Dev->>CLI: privward remediate <finding_id> --confirm-send
    CLI->>Red: Extract minimal lines around finding (redact secrets)
    Red-->>CLI: Redacted snippet + approved DPDP rule guidance
    CLI->>LLM: Structured prompt (untrusted code fenced)
    LLM-->>CLI: Strict JSON {explanation, unified_diff, test_notes}
    CLI->>Val: Validate JSON schema + diff paths (no traversal / no unrelated files)
    alt Invalid JSON or Unsafe Patch
        Val-->>Dev: Reject patch with explicit failure reason
    else Valid Patch Format
        Val->>Val: Copy project into ephemeral temp workspace
        Val->>Val: Apply diff + run syntax check + unit/project tests (no net, timeout, non-root)
        Val->>Scan: Rescan modified files with Semgrep/Opengrep & Checkov/Gitleaks
        Scan-->>Val: Post-fix findings delta
        Val-->>Dev: Report status (verified_resolved | regression_detected | failed_tests) + diff preview
        Dev->>Dev: Human reviews & applies/rejects patch
    end
```

### Mandatory Honesty States
- Never show "Fixed!" merely because the LLM returned a patch.
- Only mark `fix_verified_resolved` when: (1) diff parses & applies cleanly, (2) syntax check passes, (3) applicable tests run & pass *(or explicitly report `tests_skipped_none_found`!)*, (4) target finding fingerprint disappears on rescan, and (5) zero new findings appear in changed files.

---

## 6. SARIF 2.1.0 Mapping Strategy

GitHub Code Scanning ingests SARIF 2.1.0 natively when uploaded via `github/codeql-action/upload-sarif`.

| PrivWard Finding Field | SARIF 2.1.0 Target |
|---|---|
| `rule_id` / `sub_rule_id` | `runs[0].tool.driver.rules[].id` |
| `title` | `rule.shortDescription.text` |
| `explanation` + `legal_mappings` | `rule.fullDescription.text` + `rule.help.markdown` |
| `severity` (`critical`/`high` → `error`; `medium` → `warning`; `low`/`info` → `note`) | `result.level` |
| `location.file_path`, `start_line`, `start_column`, `end_line`, `end_column` | `result.locations[0].physicalLocation` |
| `fingerprint` | `result.partialFingerprints.privwardFingerprint` |
| `evidence.snippet` *(redacted!)* | `result.locations[0].physicalLocation.region.snippet.text` |
| `confidence`, `legal_certainty`, `commencement_status` | `result.properties` |

> **GitHub Limit Awareness:** Keep SARIF files well under GitHub's size/result caps (e.g., max 1,000 results per run in typical UI readability; warn when truncated) and ensure **redacted** snippets only.

---

## 7. Future-Ready SaaS Data Model (Post-MVP — Phase 5)

PostgreSQL 16+ schema designed for **strict multi-tenant isolation** (every tenant-owned table carries `organization_id` with composite FK/index and optional Postgres Row-Level Security).

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ ORG_MEMBERSHIPS : has
    USERS ||--o{ ORG_MEMBERSHIPS : joins
    ORGANIZATIONS ||--o{ GITHUB_INSTALLATIONS : connects
    ORGANIZATIONS ||--o{ REPOSITORIES : owns
    GITHUB_INSTALLATIONS ||--o{ REPOSITORIES : grants
    REPOSITORIES ||--o{ SCAN_RUNS : triggers
    SCAN_RUNS ||--o{ SECURITY_FINDINGS : produces
    DPDP_RULE_DEFINITIONS ||--o{ SECURITY_FINDINGS : maps
    SECURITY_FINDINGS ||--o{ REMEDIATION_ATTEMPTS : has
    ORGANIZATIONS ||--o{ AUDIT_EVENTS : logs
    ORGANIZATIONS ||--o{ SUBSCRIPTION_PLANS : subscribes

    ORGANIZATIONS {
        uuid id PK
        string name
        string slug UK
        timestamp created_at
    }
    USERS {
        uuid id PK
        string email UK
        string github_user_id UK
        string full_name
    }
    ORG_MEMBERSHIPS {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        string role "owner|admin|developer|viewer"
    }
    GITHUB_INSTALLATIONS {
        uuid id PK
        uuid organization_id FK
        bigint installation_id UK
        jsonb permissions_snapshot
    }
    REPOSITORIES {
        uuid id PK
        uuid organization_id FK
        uuid github_installation_id FK
        string full_name
        string default_branch
        boolean active
    }
    SCAN_RUNS {
        uuid id PK
        uuid organization_id FK
        uuid repository_id FK
        string commit_sha
        string pr_number
        string status "queued|running|completed|failed"
        string scanner_version
        string catalogue_version
        jsonb summary_counts
        timestamp started_at
        timestamp completed_at
    }
    SECURITY_FINDINGS {
        uuid id PK
        uuid organization_id FK
        uuid scan_run_id FK
        uuid repository_id FK
        string fingerprint
        string rule_id
        string sub_rule_id
        string severity
        string confidence
        string file_path
        int start_line
        text redacted_evidence
        jsonb legal_mappings_snapshot
        string verification_status
        string remediation_status
    }
    DPDP_RULE_DEFINITIONS {
        uuid id PK
        string dpdp_rule_id
        string catalogue_version
        string act_section
        string dpdp_rule
        date effective_date
        string commencement_status
        string legal_certainty
        jsonb payload
    }
    REMEDIATION_ATTEMPTS {
        uuid id PK
        uuid organization_id FK
        uuid finding_id FK
        string llm_provider
        string model_name
        text proposed_diff
        string validation_status
        jsonb validation_report
        uuid reviewed_by_user_id FK
        timestamp created_at
    }
    AUDIT_EVENTS {
        uuid id PK
        uuid organization_id FK
        uuid actor_user_id FK
        string action
        string resource_type
        string resource_id
        jsonb metadata
        timestamp created_at
    }
    SUBSCRIPTION_PLANS {
        uuid id PK
        uuid organization_id FK
        string tier "community|starter|team"
        int monthly_ai_quota
        int ai_used_this_month
        string status
    }
```

### Planned REST API Surface (Post-MVP — Phase 5)
All tenant endpoints enforce authenticated JWT/session + RBAC + `organization_id` scoping and cursor pagination:
- `POST /api/v1/scans` · `GET /api/v1/scans` · `GET /api/v1/scans/{scan_id}` *(ingestion accepts normalized SARIF/JSON from GitHub Action via scoped scan token)*
- `GET /api/v1/findings` · `GET /api/v1/findings/{finding_id}` *(filters: severity, confidence, rule_id, status, repo_id, file_path)*
- `POST /api/v1/remediations` · `GET /api/v1/remediations/{id}` · `POST /api/v1/remediations/{id}/validate`
- `GET /api/v1/repositories` · `POST /api/v1/repositories`
- `GET /api/v1/rules` *(read-only public catalogue endpoint)*
- `GET /api/v1/organizations`

---

## 8. Future Hosted AWS Topology (Post-MVP — Phase 5+)

- **Region:** `ap-south-1` (Mumbai) for Indian customer data residency & low latency.
- **Compute:** ECS Fargate (API service + optional Celery worker only when async load demands it).
- **Database:** Amazon RDS PostgreSQL (private subnet, encrypted at rest with KMS, automated backups).
- **Storage:** Amazon S3 (private, Block Public Access ON, SSE-KMS, lifecycle expiry) for approved JSON/SARIF/Markdown artifacts.
- **Secrets:** AWS Secrets Manager (zero plaintext keys in task definitions or repo).
- **Observability:** CloudWatch Logs (structured JSON, scrubbed of secrets/PII, 1-year retention consideration per Rule 6(1)(e) for PrivWard's own ops!) + Billing Budget Alarms **before** provisioning paid resources.
- **Auth / Network:** VPC with public ALB (HTTPS/TLS 1.2+) → private app subnets → private DB subnet; least-privilege IAM task roles (no wildcard `*`).
