# PrivWard — Technology Stack, Tool Feasibility & Licensing Assessment

> **Last Updated:** 2026-12-29  
> **Guiding Rule:** Prefer boring, well-documented, permissively licensed tools that match a Python-first founder. Avoid Kubernetes, Kafka, microservices, or vector DBs in MVP.

---

## 1. Learning Primer (Why These Tools Exist)

Before committing to the stack, here is the mental model connecting it to your background:

- **AST (Abstract Syntax Tree) / Pattern SAST (Semgrep / Opengrep):** Instead of dumb regex search (which gets fooled by comments or formatting), AST scanners parse code into a tree of syntax nodes — so they know the difference between `"user.email"` in a comment vs. `logger.info(user.email)` in a real function call.
- **Taint Analysis:** Traces data from a **source** (e.g., `req.body.email`, `User.phone`) to a **sink** (e.g., `logger.info()`, `localStorage.setItem()`, `mixpanel.track()`). Think of it as tracking a packet label across hops, except statically in code.
- **IaC Scanning (Checkov):** Reads declarative cloud templates (Terraform `.tf` files) *before* deploying to AWS and checks graph/attribute rules (e.g., `acl = "public-read"` or missing `server_side_encryption_configuration`).
- **Secret Scanning (Gitleaks):** Uses tuned regex + Shannon entropy (randomness scoring) to detect API keys, private keys, and tokens in files and Git history — similar to anomaly scoring against normal code text.
- **SARIF 2.1.0 (Static Analysis Results Interchange Format):** A standard JSON format invented so *any* scanner can report bugs to GitHub Code Scanning, VS Code, and dashboards using one schema.

---

## 2. Core Stack Matrix & Trade-offs

| Layer | Choice | License | Phase | Why Chosen | Key Trade-off / Alternative |
|---|---|---|---|---|---|
| **Primary Language** | **Python 3.12** (managed via `uv`) | PSF | MVP | Matches founder skill set; rich AST/Pydantic/CLI ecosystem | Local Homebrew default is Python 3.15.3; pinning 3.12 avoids Checkov C-ext breakage |
| **Package / Env Manager** | **`uv`** (already installed) | MIT/Apache-2.0 | MVP | 10–100x faster than pip, lockfiles (`uv.lock`), manages Python versions | Small learning curve vs `venv`+`pip` |
| **CLI Framework** | **Typer** (+ Rich for tables) | MIT | MVP | Type-hinted Python CLI, auto help text, great DX | Alternative: Click (lower-level; Typer wraps Click) |
| **Data Validation / Schemas** | **Pydantic v2** | MIT | MVP | Strict runtime validation for findings, `.privward.yaml`, DPDP rules, and **LLM JSON outputs** | Slight import overhead; worth it for type safety |
| **Code SAST Engine** | **Semgrep CE** *or* **Opengrep** *(see Section 3!)* | LGPL-2.1 | MVP | Fast multi-language YAML rules for Python/JS/TS/React/Next.js | Must write **our own rules** (avoid Semgrep Registry proprietary license!) |
| **IaC Scanner** | **Checkov** | Apache-2.0 | MVP | Native Terraform/S3/IAM graph checks + custom Python/YAML checks + SARIF | Slow startup on huge repos; pin Python 3.10–3.13 |
| **Secret Scanner** | **Gitleaks** (Go binary) | MIT | MVP | Industry-standard speed, tuned detectors, native SARIF output | External binary dependency (must install/bundle version-pinned binary in Docker & Action) |
| **Config / Inventory** | YAML (`ruamel.yaml` or `pyyaml`) + JSON Schema + Pydantic | MIT | MVP | Human-editable in Git (`.privward.yaml`); easy IDE autocomplete | YAML footguns (`on`/`off` booleans, indentation) — enforce strict Pydantic parsing |
| **AI Remediation** | Provider abstraction (`httpx` / official SDKs) supporting OpenAI, Anthropic, Gemini + BYO key | N/A | MVP | Zero vendor lock-in; optional (deterministic scan works offline) | Must guard against prompt injection, rate limits, and cost spikes |
| **Backend API** | **FastAPI** + **SQLAlchemy 2.x** + **Alembic** | MIT | Post-MVP | Async Python, Pydantic-native, auto OpenAPI docs | Don't build before CLI + GitHub Action work |
| **Database** | **PostgreSQL 16+** | PostgreSQL | Post-MVP | Relational integrity, JSONB for flexible evidence/metadata, Row-Level Security (RLS) option for tenant isolation | SQLite only for quick local tests — use Postgres in Docker Compose |
| **Background Queue** | **Redis + Celery** (or RQ/Arq) | BSD | Post-MVP / Future | Needed only when hosted API triggers async scans/AI jobs | Do **not** add until async HTTP latency actually requires it |
| **Frontend Dashboard** | **Next.js (App Router) + React + TypeScript + Tailwind** | MIT | Post-MVP | Best-in-class developer SaaS UI ecosystem; founder wants to learn TS/React | Skip in Phases 1–4; start with clean Markdown/SARIF/terminal UX |
| **Containers** | **Docker** + Docker Compose | Apache-2.0 | MVP (Action/local DB) | Reproducible runner packaging for Gitleaks+Checkov+Semgrep/Opengrep | Not installed locally yet; not a hard multi-tenant sandbox by itself |
| **Cloud & IaC** | **AWS** (ECS Fargate, RDS Postgres, S3, Secrets Manager, CloudWatch, IAM, VPC) + **Terraform** | Commercial / BSL-1.1 (TF) | Post-MVP (Phase 5+) | Matches founder learning goal & Indian customer data residency (`ap-south-1` Mumbai!) | Alternative: OpenTofu (MPL-2.0) if strict OSS IaC license matters |
| **Testing & Quality** | **pytest**, **ruff**, **mypy**, **pip-audit / trivy** | MIT / Apache | MVP | Fast linting, static typing, dependency CVE checks | Enforce in GitHub Actions from Day 1 |

---

## 3. Critical Architectural Decision: Semgrep CE vs. Opengrep (Spike Required in Phase 1)

During Phase 0 research, we identified a **major ecosystem shift (2025–2026)** that directly impacts PrivWard's commercial viability:

| Criterion | Semgrep CE (OSS) | Opengrep (Community Fork, 2025+) |
|---|---|---|
| **Engine License** | LGPL-2.1 | LGPL-2.1 |
| **Rules License Trap** | Semgrep Registry uses **Semgrep Rules License v1.0** — prohibits embedding/competing in commercial SaaS without license! | Uses open-source rules ecosystem; **PrivWard authors its own original rules under our license anyway** |
| **Taint Analysis Scope** | Single-function only (cross-function / inter-file gated behind paid Semgrep Pro) | Native cross-function (intra-file) + evolving inter-file taint analysis (v2.x) in OSS CLI |
| **Python 3.13–3.15 Target Parsing** | Parses AST via OCaml/Tree-sitter (independent of system Python runtime) | Parses AST independently; actively adds modern Python grammar support |
| **Ecosystem Familiarity** | Higher brand recognition in tutorials & job descriptions | Drop-in CLI & YAML-rule compatible with Semgrep syntax |
| **Maturity / Stability Risk** | Very mature | Newer consortium fork (verify exact stability & wheel/binary installs on macOS arm64 + Linux) |

> **Decision (Measured in Milestone 1.1 — see [ADR-001](ADR-001-scanner-engines.md)):** Adopted **`Opengrep v2.2.0` (`--taint-intrafile`)** as our primary SAST engine behind `scanners/sast_adapter.py`, alongside **`Checkov 3.4.20`** (Python 3.12) and **`Gitleaks 8.30.1`** (`gitleaks dir`/`git`). Semgrep CE `1.190.0` crashed in offline sandboxed mode (`ca-certs: empty trust anchors`), missed cross-function intra-file taint, and returned `"requires login"` in `extra.lines`. PrivWard writes **100% original Semgrep-YAML-compatible rules** — never bundle proprietary Semgrep Registry rules.

---

## 4. Rule-by-Rule Feasibility & Engine Assignment (PW001–PW006)

Notice how **no single tool covers all six rules**. Each rule is assigned to the engine best suited for it, plus custom Python post-processing for confidence scoring and DPDP mapping:

| Rule ID | Rule Name | Primary Engine | Custom Python Logic Needed? | Feasibility | Key False-Positive Risks & Mitigation |
|---|---|---|---|---|---|
| **PW001** | Personal data exposure in application logs | **Semgrep / Opengrep** (custom YAML + taint rules for Python `logging`/`loguru`/`print`, JS/TS `console`/`pino`/`winston`) | **Yes** — context scoring (downgrade confidence when only a generic name like `user_id` or `email_verified` appears; boost when dict/model field, regex/format, or `.privward.yaml` confirms PII; redact matched value in evidence!) | **High** (intra-function); **Medium** (cross-function/cross-file) | Logging `email_sent=True`, `phone_regex`, or hashed `sha256(email)`. Mitigate via `pattern-not`, sanitizers (`mask()`, `redact()`, `hash`), and confidence tiers (`low`/`medium`/`high`). |
| **PW002** | Personal data in browser storage | **Semgrep / Opengrep** (JS/TS/React/Next.js rules targeting `localStorage.setItem`, `sessionStorage.setItem`, `document.cookie` / IndexedDB later) | **Yes** — distinguish tokens/session IDs (security/XSS finding) vs. PII objects (DPDP privacy safeguard); differentiate UI prefs (`theme`, `sidebar_open`) from `user`/`profile`/`pan`/`aadhaar` | **High** | Storing `theme` or non-sensitive draft IDs; storing `localStorage.setItem("email_optin_banner_dismissed", "true")`. Mitigate with allowlisted non-PII suffixes/booleans and AST key+value inspection. |
| **PW003** | Personal data sent to analytics / telemetry | **Semgrep / Opengrep** (configurable sinks: `mixpanel.track`, `posthog.capture`, `analytics.track`, `gtag`, `amplitude`, `sentry.setUser`, CleverTap, MoEngage) | **Yes** — merge built-in SDK sink list with user-declared processors from `.privward.yaml`; label as **`suspicious_data_flow`** (never "confirmed legal disclosure" — runtime payload/network consent isn't visible statically!) | **Medium** (static only) | Anonymized/hashed identifiers (`distinct_id: uuid`), internal boolean flags (`has_phone: true`), or consent-gated wrappers. Without runtime network checks or inter-file taint, flag with honest confidence (`low`/`medium`) & `verification_status: needs_runtime_check`. |
| **PW004** | Insecure cloud storage & IAM IaC configuration | **Checkov** (built-in AWS Terraform checks e.g. S3 public access block, bucket ACL, SSE/KMS encryption, versioning, access logging, overly permissive IAM `*`) + **custom Checkov YAML/Python checks** | **Yes** — map raw Checkov IDs (e.g., `CKV_AWS_19`, `CKV_AWS_20`, `CKV_AWS_53–56`) to `PW004` sub-checks and attach DPDP Rule 6 metadata; filter out intentionally public static-website assets only when explicitly annotated | **Very High** | Intentionally public marketing-asset buckets, dev/sandbox Terraform modules. Mitigate by supporting inline waiver comments + `.privward.yaml` bucket classifications (`contains_personal_data: true/false`). |
| **PW005** | Exposed secrets | **Gitleaks** (pinned binary, JSON output) | **Yes** — map to `PW005`, **redact actual secret values** (`sk_live_****...****`), classify strictly as `category: security` (NOT auto-mapped to DPDP violation unless explicitly tied to personal-data datastore access after human triage), avoid re-scanning `.git` bloat when PR-only mode is requested | **Very High** | Test/mock keys (`EXAMPLE_KEY`, fixture files, JWT docs). Mitigate via `.gitleaksignore` / allowlist patterns and severity downgrade inside `tests/` or `fixtures/`. |
| **PW006** | Missing / incomplete privacy inventory information | **Custom Python Validator** (Pydantic v2 + JSON Schema) | **100% Custom** — locates and validates `.privward.yaml`; flags missing categories, purposes, owners, processors, retention, deletion mechanisms, storage locations. Never asserts legal non-compliance! | **Very High** | Repos with zero personal data (e.g., pure math utility library) or early prototypes. Mitigate with `processes_personal_data: false` opt-out and `severity: info/low` defaults. |

> **Honest Feasibility Note for PW003 & Indian Identifiers:**
> - **Aadhaar / PAN / Phone regexes** belong as *supplementary* Semgrep/Python literal checks — and Aadhaar detection **should run the Verhoeff checksum** in Python post-processing to avoid flagging every random 12-digit timestamp/order ID!
> - **Cross-file flows** (e.g., Controller fetches `User` in `routes.py` → calls helper in `utils/log.py` → logs field) will be **missed** by single-function Semgrep CE rules. Document this explicitly as a known MVP limitation until inter-file analysis lands (Post-MVP).

---

## 5. External Tooling & Packaging Risks

1. **Dual-runtime packaging:** Semgrep/Opengrep (binary/Python) + Checkov (Python) + Gitleaks (Go binary). In Phase 1 local dev, document exact pinned versions + installer script (`scripts/install_tools.sh`). In Phase 3 GitHub Action, distribute a **Docker-based GitHub Action** with SHA-pinned tool versions so customer CI runners get zero version drift.
2. **Subprocess safety:** Never pass user filenames through `shell=True`! Always call `subprocess.run([exe, arg1, arg2], shell=False, timeout=..., check=False)` and enforce path normalization against directory traversal.
3. **Rule licensing hygiene:** Maintain `NOTICE` / `THIRD_PARTY_LICENSES.md`. Write **all** PrivWard Semgrep/Checkov custom rules from scratch (or incorporate only verified Apache/MIT/LGPL sources with attribution).
4. **Offline determinism:** Pin tool versions and pass `--metrics=off` / disable remote rule fetching & telemetry in Semgrep/Opengrep/Checkov so customer CI scans work deterministically and leak **zero** telemetry.
5. **AWS Mumbai (`ap-south-1`):** When deploying the hosted SaaS backend in Phase 5, default RDS & S3 to `ap-south-1` so Indian customer metadata remains in-region (good trust signal, even though DPDP Act permits cross-border transfers except to notified restricted countries under s.16).
