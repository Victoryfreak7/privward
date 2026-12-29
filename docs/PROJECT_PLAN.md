# PrivWard — Project Plan & Product Requirements Document (Phase 0)

> **Status:** Phase 0 — Planning & Feasibility (No production code started)  
> **Last Updated:** 2026-12-29  
> **Tagline:** *Privacy and security checks that developers can actually fix.*  
> **Brand Name:** `PrivWard` (replaced earlier provisional name `PrivacyGate` due to `privacygate.io` conflict; complete live trademark/domain/PyPI clearance before Phase 6 launch — see Section 7).

> [!IMPORTANT]
> **Legal Disclaimer:** PrivWard is a **developer privacy-engineering and security tool**, not a legal compliance certification platform, audit service, or law firm. Findings indicate *technically detectable patterns* mapped to statutory provisions for engineering review. They do **not** constitute legal advice and cannot certify compliance with India's Digital Personal Data Protection Act, 2023 (DPDP Act) or the DPDP Rules, 2025.

---

## 1. Executive Summary & Market Timing

PrivWard helps engineering teams (initially **5–50 developers** at Indian SaaS startups and software development agencies) catch technically detectable privacy-security weaknesses in source code and infrastructure-as-code (IaC), map those findings to relevant provisions of India's DPDP framework, and propose **verified** code fixes for human review.

### Why Timing Matters (As of December 29, 2026)

India's DPDP regulatory framework follows a phased commencement schedule notified on **November 13, 2025** (publicly uploaded **November 14, 2025**):

| Milestone | Notification | Effective Date | What Enters Into Force | Status (Dec 29, 2026) |
|---|---|---|---|---|
| Phase 1 | G.S.R. 843(E) / G.S.R. 846(E) | **Nov 13, 2025** | DPDP Act definitions, Data Protection Board of India (DPBI) setup (G.S.R. 844(E) & 845(E)); Rules 1, 2, 17–21 | **In force** |
| Phase 2 | G.S.R. 843(E) / G.S.R. 846(E) | **Nov 13, 2026** | Consent Manager registration & oversight (Act s.6(9), s.27(1)(d); Rule 4) | **In force** |
| Phase 3 | G.S.R. 843(E) / G.S.R. 846(E) | **May 13, 2027** | Core Data Fiduciary obligations & Data Principal rights — **Act s.3–17 (incl. s.8 & s.12), s.28–34 penalties; Rules 3, 5–16 (incl. Rules 6, 7, 8), 22–23** | **~4.5 months away** |

> **Strategic Insight:** Most Indian SaaS teams will scramble during Q1–Q2 2027 as May 13, 2027 approaches. Legal checklists already exist (Sprinto, Scrut, consultants), but **developer-first, low-friction CI checks that verify fixes** remain underserved.

---

## 2. Problem Statement & Target Users

### The Problem
1. **Generic SAST tools miss privacy context.** Standard scanners flag SQLi/XSS, not whether an app logs a user's Aadhaar/phone number, dumps customer objects to `localStorage`, or sends email addresses to Mixpanel/PostHog without flagging it in a data map.
2. **GRC compliance platforms are built for auditors, not devs.** Dashboards ask CTOs to upload PDF policies and check boxes, leaving developers with vague tickets like "Implement Rule 6 safeguards."
3. **Alert fatigue kills adoption.** Traditional scanners output hundreds of unverified warnings with high false-positive rates and no verified remediation path.
4. **Source-code privacy anxiety.** Early-stage startups hesitate to upload full private repositories to an unproven third-party startup's servers.

### Target Customers

| Segment | Role | Pain Point | Phase |
|---|---|---|---|
| **Primary:** Indian SaaS startups (5–50 devs) | CTO / Eng Lead / Full-stack dev | Prepping for May 2027 DPDP enforcement without a dedicated AppSec/privacy engineer | MVP |
| **Primary:** Software dev agencies | Tech Lead | Delivering DPDP-aware client apps (Next.js/FastAPI/AWS) quickly and consistently | MVP |
| **Secondary:** Individual / freelance / AI devs | Builder | Shipping customer-facing apps without leaking PII into logs, analytics, or LLM prompts | MVP (Open Core) |
| **Out of scope for MVP:** Enterprises (500+ devs) | CISO / DPO | SSO, SOC 2 custom SLAs, on-prem appliances, cross-team governance | Future enhancement |

---

## 3. Workspace Environment Snapshot (Inspected 2026-12-29)

Inspection of `/Users/saksham/Developer/Code` established the current baseline:

- **No existing PrivWard codebase** exists yet. This planning suite lives in `/Users/saksham/Developer/Code/privward/docs/` so it stays cleanly isolated from unrelated folders (`JS/`, `PY/`, `TS/`, `deepfake-capstone/`).
- **Available tools locally:**
  - `python3` → **3.15.3** (Homebrew default) and `python3.14` → **3.14.11**
  - `uv` → installed at `/Users/saksham/.local/bin/uv` (**major win** — lets us pin Python 3.12/3.13 cleanly per project without breaking Homebrew)
  - `git` → 2.56.1
  - `node` → v24.12.0, `npm` available
  - `brew` → available
- **Not yet installed (needed during Phase 1+):** `semgrep` / `opengrep`, `checkov`, `gitleaks`, `docker`, `terraform`, `aws`.

> **Environment Uncertainty Flag:** Checkov officially documents support for Python 3.10–3.13. Running on Python 3.15.3 would likely break C-extension/dependency installs. We will pin **Python 3.12** (or 3.13 after smoke-testing Checkov) via `uv`.

---

## 4. Feature Scope & Classification

Every major capability is classified as **MVP** (Phases 1–4, open-core CLI + GitHub Action + single verified remediation demo), **Post-MVP** (Phases 5–6, hosted SaaS MVP + launch), or **Future enhancement** (Phase 7, post-validation expansion).

| ID | Feature | System | Classification | Notes / Legal Flag |
|---|---|---|---|---|
| F01 | Repo discovery, ignore handling (`.gitignore` + `.privwardignore`), safe file limits | Scanner | **MVP** | Local/runner only |
| F02 | **PW001** – Personal data exposure in logs (Python/JS/TS) | Scanner | **MVP** | Context-aware; variable name != proof |
| F03 | **PW002** – Personal data in browser storage (`localStorage`/`sessionStorage`) | Scanner | **MVP** | JS/TS/React/Next.js |
| F04 | **PW003** – Personal data sent to analytics/telemetry SDKs | Scanner | **MVP** | Configurable SDK list; flag suspicious vs confirmed |
| F05 | **PW004** – Insecure cloud storage & IAM IaC (S3, encryption, public access) | Scanner | **MVP** | Powered by Checkov + custom rules |
| F06 | **PW005** – Exposed secrets (API keys, cloud creds, private keys) | Scanner | **MVP** | Powered by Gitleaks; general security (not auto-DPDP) |
| F07 | **PW006** – Privacy inventory config (`.privward.yaml`) validator | Scanner / DPDP | **MVP** | Missing field != legal non-compliance |
| F08 | Normalized finding schema + evidence redaction + fingerprinting | Core | **MVP** | Prevents secret/PII re-exposure in reports |
| F09 | Terminal, JSON, SARIF 2.1.0, and Markdown reporters | Reporting | **MVP** | SARIF enables GitHub Code Scanning |
| F10 | Separate versioned DPDP engineering rule catalogue (`rules/dpdp/`) | DPDP Engine | **MVP** | Needs **legal review** before commercial claims |
| F11 | Statutory metadata (official link, effective date, certainty level) | DPDP Engine | **MVP** | Tracks Nov 2025 / Nov 2026 / May 2027 dates |
| F12 | Typer CLI (`privward scan <path>`) | CLI | **MVP** | Primary local developer entry point |
| F13 | GitHub Action (PR scan, SARIF upload, configurable `fail-on`) | Integration | **MVP** | Runs in GitHub-hosted runner (code stays there) |
| F14 | Vulnerable & secure fixture repos + precision/recall harness | QA / Eval | **MVP** | Required to back claims with real numbers |
| F15 | LLM provider abstraction + BYO API key + minimum-context redaction | AI Engine | **MVP** | Optional; deterministic scan never needs LLM |
| F16 | Structured JSON diff proposal + patch validator + rescan loop | AI / Validation | **MVP** | Target ≥ 1 verified fix end-to-end for v0.1 |
| F17 | Containerized / ephemeral sandbox for untrusted test execution | Validation | **MVP** (local) / **Post-MVP** (hosted) | Strict isolation before accepting third-party repos |
| F18 | Cross-file taint analysis (interprocedural across modules) | Scanner | **Post-MVP** | Evaluate Opengrep v2 vs custom AST graph |
| F19 | Code-to-inventory drift detection (code uses SDK not in `.privward.yaml`) | DPDP Engine | **Post-MVP** | Strong differentiator beyond static validators |
| F20 | FastAPI backend + PostgreSQL + SQLAlchemy + Alembic | SaaS Backend | **Post-MVP** | Only after CLI + Action show traction |
| F21 | Auth, RBAC, multi-tenant org isolation, audit logs | SaaS Backend | **Post-MVP** | Test cross-tenant isolation explicitly |
| F22 | Hosted GitHub App (webhooks, PR annotations, draft fix PRs) | Integration | **Post-MVP** | Minimum read permissions by default |
| F23 | Next.js / React security dashboard (overview, repos, findings, remediation) | Frontend | **Post-MVP** | Developer-dense dark/neutral UI |
| F24 | Public landing page, docs, sample reports, waitlist, demo video | Launch | **Post-MVP** | Phase 6 |
| F25 | Managed AI remediation quotas & subscription billing (Razorpay/Stripe) | Commercial | **Future enhancement** | Validate willingness to pay first |
| F26 | Slack/Teams alerts, scheduled scans, regression tracking | SaaS | **Future enhancement** | After early user feedback |
| F27 | Additional languages (Java/Spring, Go, Ruby) & clouds (GCP, Azure) | Scanner | **Future enhancement** | Follow customer stack demand |
| F28 | MCP / AI-agent config & prompt-data-leak scanning | Scanner | **Future enhancement** | Emerging need for Indian AI startups |
| F29 | Local/self-hosted LLM support (Ollama / vLLM) | AI Engine | **Future enhancement** | Zero-data-egress option for regulated teams |

---

## 5. Rule Scope Reconciliation (PW001–PW006)

> **Observation:** Sections 17 & 18 refer to "five initial scanner rules," while Section 4 defines **six** rules (`PW001`–`PW006`).

To resolve this cleanly without losing scope:
- **PW001–PW005** are the **five technical security/privacy-code scanning rules** (logs, browser storage, analytics, cloud storage IaC, secrets).
- **PW006** is the **declarative privacy inventory rule** validating `.privward.yaml`.

All six are planned for MVP; PW006 is implemented as a standalone YAML/JSON-Schema validator module in pure Python rather than via Semgrep/Checkov/Gitleaks.

---

## 6. Success Criteria for First Release (v0.1 Open-Core MVP)

We declare the first release successful when **every** item below is verified by executed commands/tests (never assumed):

1. Installable locally via `uv` / `pip` with documented steps.
2. `privward scan ./fixtures/vulnerable-nextjs` and `./fixtures/vulnerable-python` run cleanly offline (no LLM key needed).
3. Detects PW001–PW005 in code/IaC and validates PW006 via `.privward.yaml`.
4. Scans supported Terraform S3/IAM examples accurately.
5. Reports accurate file paths, line numbers, redacted evidence, and confidence levels.
6. Emits valid Terminal, JSON, SARIF 2.1.0, and Markdown outputs.
7. Maps applicable findings to the versioned DPDP catalogue (`rules/dpdp/`) with official citations, effective dates, and certainty labels.
8. Runs in GitHub Actions on a PR against vulnerable vs. secure fixtures and fails only when threshold is exceeded.
9. Generates at least one structured AI remediation diff (with user opt-in + BYO key), applies it in a disposable temp workspace, runs tests + rescans, and accurately reports `verified_resolved` or failure reason.
10. Automated test suite reports **measured** precision, recall, F1, false-positive rate, and runtime on fixtures.
11. Clear `README.md`, `SECURITY.md`, legal disclaimer, and known-limitations section published.

---

## 7. Key Assumptions, Uncertainties & Legal Review Queue

### Naming & Domain Check (Blocker Before Public Launch)
- **Resolved Early Conflict:** Renamed from `PrivacyGate` (`privacygate.io` is used by a crypto payment gateway) to **`PrivWard`**, avoiding several other collisions caught during screening (`piigate`, `leaklint`, `niyam*`, `pehrasec`, `dpdpgate`, `masklint`). Initial web search found no major GitHub, PyPI, or SaaS conflict for `privward`.
- **Action Required (Before Phase 6 / PyPI publish):** Run live checks on the Indian trademark registry (Class 9 & Class 42), PyPI package name (`privward`), GitHub org availability, and preferred domains (`.dev`/`.in`/`.com`).

### Key Assumptions
1. Small Indian SaaS teams primarily use **TypeScript/Next.js/React**, **Python/FastAPI**, **AWS (S3/IAM)**, **Terraform**, and **GitHub**. *(Validate via 10–15 developer interviews during Phase 1–2.)*
2. Teams prefer running scanners inside **their own GitHub Actions runners** rather than granting repo-clone access to a new SaaS startup.
3. Most developers are willing to tolerate low-noise heuristic findings **only if** confidence levels are explicit and fixes are quick to verify.

### Technical Uncertainties
1. **Engine choice (Semgrep CE vs. Opengrep):** Semgrep CE only offers single-function taint tracking, and Semgrep Registry rules carry the proprietary *Semgrep Rules License v1.0* (restricting commercial SaaS bundling). Opengrep (LGPL-2.1 fork, 2025+) preserves open-source cross-function/inter-file taint features. See `TECH_STACK.md` for our benchmark spike plan.
2. **Python version compatibility:** Local default is Python 3.15.3; Checkov officially supports 3.10–3.13.
3. **Rule precision without inter-file taint:** PW001/PW003 can generate false positives when variable names look like PII (e.g., `email_template_id`, `phone_validator_regex`). We must measure FP rate on real repos early.
4. **Hosted fix-validation sandboxing:** Standard Docker is not sufficient as a sole boundary for arbitrary untrusted repos; defer hosted execution until Firecracker/gVisor or GitHub-runner-delegated validation is evaluated.

### Items Requiring Qualified Legal Review (Before Commercial Claims)
1. Exact interpretation of **DPDP Act s.8(5) + Rule 6(1)(a)–(g)** minimum technical thresholds (e.g., when pseudonymization/masking satisfies "appropriate").
2. Reconciliation of **Rule 6(1)(e) / Rule 8(3) mandatory 1-year log retention** vs. **s.8(7) erasure obligation** — especially when logs accidentally contain personal data (PW001!).
3. Scope of **Rule 8(1)–(2) & Third Schedule** (currently targets large e-commerce ≥2 crore users, online gaming ≥50 lakh, social media ≥2 crore — verify whether any SaaS customer falls outside it and how to phrase `applicability_status`).
4. Interaction of **DPDP s.8(6) / Rule 7 (72-hour breach intimation)** with CERT-In 6-hour incident reporting directions (outside DPDP, flagged only as advisory note if lawyer approves).
5. Mapping **exposed secrets (PW005)** and **analytics SDK disclosures (PW003)** — legal counsel must confirm phrasing so we never claim a code pattern equals statutory non-compliance.
6. Privacy policy / terms of service for PrivWard itself (especially when handling BYO LLM prompts or hosted findings metadata).
7. Open-core license choice (**Apache-2.0** vs **AGPL-3.0**) and ensuring zero license violation from bundled engines/rules.

---

## 8. Product & Learning Principles (Co-Founder Contract)

- **Teach before building:** Every new security/cloud concept (AST, taint analysis, SARIF, IAM least privilege, container escapes, multi-tenant isolation) gets a short plain-English explanation before coding.
- **One milestone at a time:** Small PR-sized increments with runnable tests.
- **Zero fake metrics or legal hallucinations:** Every benchmark number is measured; every statutory mapping links to a primary publication and states uncertainty.
- **Connect to your strengths:** Where helpful, we'll relate concepts to your ML/IDS background (e.g., *precision/recall/F1 and alert fatigue in IDS ≈ false-positive tuning in SAST*; *anomaly detection vs. signature rules*).
