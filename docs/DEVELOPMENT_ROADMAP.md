# PrivWard — Development Roadmap, Backlog & Evaluation Plan

> **Last Updated:** 2026-12-29  
> **Pace Assumption:** ~3–4 focused hours/day (~21–28 hrs/week). The 8-week schedule targets a credible **Open-Core v0.1 MVP + Demo + Initial SaaS Prototype** — *not* a production-hardened multi-tenant commercial platform (which needs additional Phase 5–6 hardening + legal review).  
> **Hard External Milestone:** India's core DPDP obligations (s.8, s.12, Rules 6–8) enter into force on **May 13, 2027** (~19.5 weeks from today!).

---

## 1. Phase Overview & Go/No-Go Gates

| Phase | Goal | Classification | Exit Criterion (Go/No-Go Gate) |
|---|---|---|---|
| **Phase 0** | Research, architecture, schemas, threat model, backlog | Foundation *(Done)* | All 7 docs reviewed & approved by founder; tool spike ready |
| **Phase 1** | Local Scanner MVP (CLI + PW001–PW005 + fixtures + JSON/Terminal) | **MVP** | `privward scan ./fixtures/vulnerable-python` & `vulnerable-nextjs` detect seeded bugs accurately offline |
| **Phase 2** | Versioned DPDP Rule Engine + PW006 (`.privward.yaml`) + SARIF/MD | **MVP** | Every legal mapping traces to verified official source PDF; precision/recall measured on fixtures |
| **Phase 3** | GitHub Action + PR checks + vulnerable demo repo | **MVP** | Vulnerable PR fails at configured threshold + posts SARIF; secure PR passes cleanly |
| **Phase 4** | AI Remediation + Isolated Patch Validator (opt-in BYO key) | **MVP** | ≥1 end-to-end verified fix (`verified_resolved`), ≥1 deliberate failure accurately rejected, prompt-injection tests pass |
| **Phase 5** | Hosted SaaS MVP (FastAPI + Postgres + Auth + GitHub App + Next.js) | **Post-MVP** | User signs in, connects repo, views scan history & org isolation passes negative tests |
| **Phase 6** | Public Launch (naming clearance, docs, landing page, demo video, feedback) | **Post-MVP** | External dev installs OSS CLI from README & runs first scan in <5 minutes |
| **Phase 7** | Commercial Expansion (verified fix PRs, billing, alerts, more langs/clouds, MCP scanning) | **Future enhancement** | Triggered **only** after active developer usage & validated willingness to pay |

---

## 2. Prioritized Backlog With Dependencies

| ID | Task | Phase | Class | Depends On | Effort | Deliverable / Acceptance Criteria |
|---|---|---|---|---|---|---|
| **B01** | Pin Python 3.12 via `uv`, scaffold `packages/scanner`, `ruff`, `mypy`, `pytest` | P1 | MVP | Phase 0 | S | Clean CI-ready package; `privward --help` runs |
| **B02** | Install & benchmark **Opengrep vs. Semgrep CE** + Checkov + Gitleaks on macOS arm64 | P1 | MVP | B01 | M | ADR recording engine pick, versions, install script `scripts/install_tools.sh`, offline flags |
| **B03** | Build `core/discovery.py` (safe walker, symlink guard, `.gitignore`, size caps) | P1 | MVP | B01 | S | Unit tests for symlink escape, oversized file, ignore rules |
| **B04** | Create deliberately vulnerable & secure fixtures (`vulnerable-python`, `secure-python`, `vulnerable-nextjs`, `secure-nextjs`, `terraform-examples`) | P1 | MVP | B01 | M | Ground-truth manifest `expected_findings.yaml` for eval |
| **B05** | Define Pydantic v2 `Finding` schema, `redactor.py`, fingerprinting | P1 | MVP | B01 | S | Schema validation + tests proving zero raw secret leakage |
| **B06** | Implement **PW001** (logs: Python/JS/TS) custom YAML rules + context confidence scorer | P1 | MVP | B02, B04, B05 | M | Detects seeded PII logs; ignores safe booleans/hashed fields |
| **B07** | Implement **PW002** (browser storage: React/Next.js/TS) custom YAML rules | P1 | MVP | B02, B04, B05 | S | Flags PII/token patterns; ignores `theme`/`locale` |
| **B08** | Implement **PW003** (analytics SDK sinks: Mixpanel/PostHog/Segment/Sentry/CleverTap/etc.) | P1 | MVP | B02, B04, B05 | M | Flags suspicious flows honestly (`needs_runtime_check`) |
| **B09** | Implement `checkov_adapter.py` + **PW004** mapping (S3 public access, SSE/KMS, IAM `*`) | P1 | MVP | B02, B04, B05 | M | Detects insecure Terraform fixtures; ignores hardened ones |
| **B10** | Implement `gitleaks_adapter.py` + **PW005** mapping + mandatory secret redaction | P1 | MVP | B02, B04, B05 | S | Detects seeded keys; classified `not_dpdp_specific`; **redacted** |
| **B11** | Wire Orchestrator + Terminal (Rich) & JSON reporters + Typer CLI (`privward scan`) | P1 | MVP | B03, B06–B10 | M | End-to-end local scan works offline with non-zero exit on `--fail-on` |
| **B12** | Download official DPDP Gazette PDFs, record SHA-256 hashes, verify Rule 14 / s.12 wording | P2 | MVP | Phase 0 | S | `rules/dpdp/sources.yaml` verified against primary text |
| **B13** | Build `rules/dpdp/v2026.12/catalogue.yaml` + schema + loader + unit tests | P2 | MVP | B05, B12 | M | Independent catalogue validation tests pass |
| **B14** | Build `.privward.yaml` schema + **PW006** validator (incl. `processes_personal_data: false`) | P2 | MVP | B05, B13 | M | Flags missing/incomplete inventory without claiming illegality |
| **B15** | Build **SARIF 2.1.0** & **Markdown** reporters + DPDP enrichment | P2 | MVP | B11, B13, B14 | M | Validated against official SARIF 2.1.0 JSON Schema |
| **B16** | Build fixture evaluation harness (`scripts/eval_fixtures.py`) | P2 | MVP | B04, B11, B14 | S | Outputs measured Precision, Recall, F1, FP rate, runtime, RSS memory |
| **B17** | Containerize scanner (`Dockerfile` with pinned Opengrep/Semgrep, Checkov, SHA-checked Gitleaks) | P3 | MVP | B15 | M | Reproducible offline image; runs as non-root |
| **B18** | Build GitHub Action (`integrations/github-action/action.yml`) + PR step summary | P3 | MVP | B17 | M | `fail-on` works; uploads SARIF cleanly with minimal permissions |
| **B19** | Set up repo CI (`.github/workflows/ci.yml`: pytest, ruff, mypy, `pip-audit`, Trivy, Action test) | P3 | MVP | B18 | S | Vulnerable test PR fails; secure test PR passes |
| **B20** | Implement LLM provider abstraction (OpenAI / Anthropic / Gemini via BYO key) + strict JSON schema | P4 | MVP | B15 | M | Provider swappable via config; zero API keys in logs |
| **B21** | Build minimal-context redacting prompt builder with prompt-injection defenses & `--confirm-send` | P4 | MVP | B05, B20 | M | Dry-run preview shows exact outbound payload; untrusted text fenced |
| **B22** | Build patch validator (path-traversal guard, temp workspace, containerized `--network=none` test runner, rescan diff) | P4 | MVP | B11, B17, B20, B21 | L | Accurately distinguishes `verified_resolved` vs test failure vs regression |
| **B23** | AI remediation evaluation run against deterministic-only baseline on fixtures | P4 | MVP | B16, B22 | M | Measured valid-diff %, apply %, tests-passed %, resolved %, regression % |
| **B24** | Interview 10–15 Indian SaaS CTOs / dev-agency leads *(parallel discovery!)* | P1–P4 | MVP | None | M | Validated top rules, stack, pricing sensitivity, May 2027 urgency |
| **B25** | Final live trademark (India Class 9/42), PyPI, GitHub org & domain clearance for `PrivWard` | P5/P6 | Post-MVP | None | S | Verified legal/domain availability before public launch |
| **B26** | Code-to-inventory drift check (`PW006-06`) & cross-file taint spike (Opengrep v2) | P5 | Post-MVP | B14, B16 | L | Catches undeclared SDK imports in code vs `.privward.yaml` |
| **B27** | FastAPI backend + Postgres + Alembic + GitHub OAuth + RBAC + multi-tenant tests | P5 | Post-MVP | B18, B24 | L | Cross-tenant negative tests pass; AWS `ap-south-1` budget alerts set |
| **B28** | Minimal-permission GitHub App (PR check ingestion, scan history, draft fix PRs) | P5 | Post-MVP | B27 | L | Read-only scan mode works; draft PR requires explicit opt-in |
| **B29** | Next.js + TS dashboard (Landing, Overview, Repo, Findings, Detail, Remediation, Settings) | P5/P6 | Post-MVP | B27 | L | Responsive dark/neutral developer UI with empty/error states |
| **B30** | Terraform IaC (ECS Fargate, RDS, S3, Secrets Manager, CloudWatch, VPC, Budgets) | P5/P6 | Post-MVP | B27 | M | `terraform plan` clean; zero wildcard IAM; budget alarms live |
| **B31** | Public Launch pack (README, SECURITY.md, legal-reviewed disclaimer/policy, demo video, waitlist) | P6 | Post-MVP | B19, B23, B25 | M | New dev runs first scan in <5 min; counsel review completed |
| **B32** | Commercial expansion (quotas, Razorpay/Stripe billing, Slack alerts, Go/Java, GCP/Azure, MCP scanning, Ollama) | P7 | Future | B31 + traction | XL | Built only after real user feedback & revenue signal |

*Effort key: S ≈ 1–2 days · M ≈ 3–5 days · L ≈ 1–2 weeks · XL = multi-week post-validation.*

---

## 3. Suggested 8-Week Build Schedule (3–4 hrs/day)

| Week | Focus | Backlog IDs | Teaching / Learning Topics |
|---|---|---|---|
| **Week 1** | Setup, Python 3.12 via `uv`, tool spike (Opengrep vs Semgrep CE), vulnerable/secure fixtures | B01–B04 | `uv` lockfiles, subprocess security, writing ground-truth test suites |
| **Week 2** | Normalized Finding schema, redactor, **PW001** & **PW002** AST/taint rules, orchestrator | B05–B07 | How AST parsing & taint sources/sinks work; tuning precision vs. recall |
| **Week 3** | **PW003** analytics, DPDP official PDF check, `rules/dpdp/` catalogue, `.privward.yaml` & **PW006** | B08, B12–B14 | Reading statutory Gazette text; separating legal rules from detector code |
| **Week 4** | **PW004** (Checkov), **PW005** (Gitleaks), Terminal/JSON/SARIF/MD reporters, eval harness | B09–B11, B15–B16 | Terraform basics (S3/IAM), SARIF 2.1.0, Shannon entropy, F1 scoring |
| **Week 5** | Docker image, GitHub Action, CI workflows, public demo repo PR test | B17–B19 | Docker hardening, GitHub Actions security (`pull_request` vs `pull_request_target`) |
| **Week 6** | AI remediation engine + prompt-injection guards + isolated patch validator + AI eval | B20–B23 | Structured LLM outputs, indirect prompt injection, diff parsing, container sandboxing |
| **Week 7** | Prototype dashboard / FastAPI slice (if P1–P4 gates pass!), Docker Compose, optional AWS staging | B27 (vertical slice) / B29 | FastAPI + SQLAlchemy, PostgreSQL tenant isolation, Terraform AWS basics |
| **Week 8** | End-to-end testing, README/SECURITY/docs, demo video, feedback from early Indian startup devs | B24, B25, B31 | Technical storytelling, open-core licensing, measuring real developer feedback |

> **Reality Check:** Weeks 7–8 cover a **prototype** dashboard + initial AWS deployment — *not* the full multi-tenant commercial GitHub App with billing. Keep the bar honest: shipping an exceptional CLI + GitHub Action + verified-fix demo beats a half-baked SaaS dashboard every time.

---

## 4. Quantitative Evaluation Plan (No Invented Metrics)

Because of your **K-Means / Isolation Forest / IDS background**, think of PrivWard like a hybrid IDS (signature + heuristic rules) evaluated on labeled benign + malicious samples:

### Deterministic Scanner Metrics (`scripts/eval_fixtures.py`)
Computed per rule (`PW001`–`PW006`) and overall against `fixtures/*/expected_findings.yaml`:
- **Precision:** $\frac{TP}{TP + FP}$ *(High precision prevents developer alert fatigue!)*
- **Recall:** $\frac{TP}{TP + FN}$ *(High recall catches real seeded issues!)*
- **F1-score:** $\frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$
- **False-positive rate on secure fixtures:** Target 0 critical/high FPs on clean reference fixtures (measure actual value!)
- **Line-number accuracy:** % of TPs matching expected line within ±1 line
- **Performance:** Wall-clock scan time (seconds) and peak memory (MB) per fixture repo

### AI Remediation Metrics (Phase 4, vs. Deterministic-Only Baseline)
- Valid structured JSON rate
- Safe patch application success rate (zero path-traversal rejections bypassed)
- Test-pass rate after patch application
- Target finding resolution rate (disappears on rescan)
- Security regression rate (new findings introduced by the AI patch)
- Rejection accuracy (deliberately broken/insecure patches caught and flagged!)

---

## 5. Immediate Next Step (Start of Phase 1, Milestone 1.1)

When you approve this plan, **do not build everything at once.** Milestone 1.1 will be small, clean, and verifiable in one session:

1. Scaffold `privward/packages/scanner/` using `uv` pinned to **Python 3.12**.
2. Add `pyproject.toml`, `ruff`, `mypy`, `pytest`, and a minimal `privward --help` Typer CLI.
3. Run the **Opengrep vs. Semgrep CE + Checkov + Gitleaks** install & smoke-test spike on your Mac and record exact versions + trade-offs.
4. Confirm tests pass before moving to Milestone 1.2 (`core/discovery.py` + `Finding` schema + `redactor.py`).
