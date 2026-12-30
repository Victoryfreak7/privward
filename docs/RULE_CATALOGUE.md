# PrivWard — DPDP Engineering Rule Catalogue & Schemas

> **Last Updated:** 2026-12-29  
> **Legal Disclaimer:** This catalogue translates statutory provisions of India's **Digital Personal Data Protection Act, 2023 (Act No. 22 of 2023)** and **DPDP Rules, 2025 (G.S.R. 846(E))** into *engineering review references*. It is **not legal advice** and **must undergo review by qualified Indian data-protection counsel** prior to commercial launch.

---

## 1. Core Design Principle: Separation of Concerns

**Legal interpretations MUST NEVER be hardcoded inside Python scanner functions or Semgrep YAML files.**

```text
rules/
├── semgrep/     # Technical detectors: "Does code pass email-like expr to logger?"
├── checkov/     # IaC detectors: "Does aws_s3_bucket block public access?"
├── gitleaks/    # Secret config: tuned allowlists / custom Indian key patterns
└── dpdp/        # Versioned legal catalogue: statutory text refs, effective dates, applicability
    ├── v2026.12/
    │   ├── catalogue.yaml
    │   └── schema.json
    └── changelog.md
```

Why?
1. **Laws & commencement dates evolve** (e.g., May 13, 2027 enforcement, future amendments, DPBI guidance, s.16 cross-border notifications) without touching scanner code.
2. **Auditability & testing:** The catalogue is independently validated against a JSON Schema / Pydantic model and versioned historically (`catalogue_version: "2026.12.1"`).
3. **LLM safety:** The AI engine reads *only* approved metadata from `rules/dpdp/` — it is **forbidden** from inventing statutory sections, penalties, or compliance requirements.

---

## 2. Official Primary Government Sources

| Source | Official Identifier | Date | Official MeitY PDF URL (SHA-256 Verified in `rules/dpdp/sources.yaml`) |
|---|---|---|---|
| **Digital Personal Data Protection Act, 2023** | Act No. 22 of 2023 | Assented Aug 11, 2023 | https://www.meity.gov.in/static/uploads/2024/02/Digital-Personal-Data-Protection-Act-2023-1.pdf · https://www.indiacode.nic.in/handle/123456789/19875 |
| **Commencement Notification (Act)** | G.S.R. 843(E) | Nov 13, 2025 *(uploaded Nov 14, 2025)* | https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf |
| **DPBI Establishment & Head Office** | G.S.R. 844(E) | Nov 13, 2025 *(uploaded Nov 14, 2025)* | https://www.meity.gov.in/static/uploads/2025/11/cc217843dc3bcb37b2b05bcc3b4e031f.pdf |
| **DPBI Composition (4 members)** | G.S.R. 845(E) | Nov 13, 2025 *(uploaded Nov 14, 2025)* | https://www.meity.gov.in/static/uploads/2025/11/f6c0837972422cf79d890bfe84cc04d6.pdf |
| **Digital Personal Data Protection Rules, 2025** | G.S.R. 846(E) | Nov 13, 2025 *(uploaded Nov 14, 2025)* | https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf |
| **Corrigenda to DPDP Rules, 2025** | G.S.R. 892(E) | Dec 10, 2025 *(uploaded Dec 11, 2025)* | https://www.meity.gov.in/static/uploads/2025/12/3c7ebbae0e5456f493f486e6845df86b.pdf |
| **Removal of Difficulties Order, 2026** | S.O. 5458(E) | Oct 5, 2026 *(uploaded Oct 6, 2026)* | https://www.meity.gov.in/static/uploads/2026/10/daf495a7b5798a3dfa72a944b51fc176.pdf |

> **Verification Status (2026-12-29):** All 7 official primary PDFs above were downloaded directly from `meity.gov.in`, SHA-256 checksummed in `rules/dpdp/sources.yaml`, and Rules 6, 7, 8, and 14 of `G.S.R. 846(E)` were verified verbatim against pages 26–30 (editorial-only corrigenda in `G.S.R. 892(E)`; s.9(1)/s.10(2)(c)(ii) wording clarifications in `S.O. 5458(E)`). Legal interpretation still requires sign-off by qualified Indian data-protection counsel (`last_legal_review_date: null`) before commercial claims or public launch.

### Phased Commencement Summary (Reference Date: 2026-12-29)

- **Nov 13, 2025 (`in_force`):** Act s.1(2), s.2, s.18–26, s.35, s.38–43, s.44(1)&(3); Rules 1, 2, 17–21.
- **Nov 13, 2026 (`in_force`):** Act s.6(9), s.27(1)(d); Rule 4 (Consent Managers).
- **May 13, 2027 (`enacted_not_yet_commenced`):** Act s.3–17 (incl. **s.8, s.12**), s.28–34 (penalties incl. **up to ₹250 Cr** for s.8(5), **up to ₹200 Cr** for s.8(6)), s.44(2) (repealing IT Act s.43A); Rules 3, 5–16 (incl. **Rules 6, 7, 8**), 22–23.

---

## 3. Initial Privacy Inventory Configuration Format (`.privward.yaml`) — PW006

Developers commit `.privward.yaml` at the root of their repository (like `CODEOWNERS` or `.editorconfig`). It supplies **business context that static code analysis cannot guess**.

### Design Principles
- Optional for running PW001–PW005 (missing file yields a single `info`/`low` PW006 advisory finding, *never* a fake "illegal app" claim).
- Explicitly supports `processes_personal_data: false` for pure libraries/utilities.
- Versioned (`schema_version: "1.0"`).
- Strict Pydantic validation rejects unknown keys or malformed dates/enums.

### Example `.privward.yaml`

```yaml
# yaml-language-server: $schema=./schemas/privward-config-v1.schema.json
schema_version: "1.0"

application:
  name: "acme-billing-api"
  owner_team: "platform-engineering"
  privacy_contact_email: "privacy@example.com"  # Non-personal role mailbox recommended
  processes_personal_data: true
  entity_classification:
    role: "data_fiduciary"  # data_fiduciary | data_processor | mixed | unknown
    third_schedule_category: "none"  # none | ecommerce_2cr | online_gaming_50l | social_media_2cr | unknown
    significant_data_fiduciary: false  # s.10 SDF status (only if notified by Govt)
  jurisdictions:
    - "IN"

data_categories:
  - id: "customer_contact"
    description: "Work email and mobile number for account auth & billing alerts"
    personal_data_types: ["email", "phone_in"]
    sensitivity_hint: "standard"  # standard | high_impact | child_data | financial | health | unknown
    purpose: "Account creation, OTP login, invoice delivery"
    lawful_basis_note: "consent"  # consent | legitimate_use | contractual_processor | needs_legal_review
    components:
      - "apps/api/app/routers/auth.py"
      - "apps/web/src/components/SignupForm.tsx"
    storage_locations:
      - id: "rds_main"
        type: "postgres"
        region: "ap-south-1"
        encrypted_at_rest: true
        personal_data: true
      - id: "s3_invoices"
        type: "aws_s3"
        resource_ref: "aws_s3_bucket.invoices"
        region: "ap-south-1"
        encrypted_at_rest: true
        personal_data: true
    retention_policy:
      period_days: 365
      basis_note: "1-year baseline log/processing retention check (Rule 6(1)(e)/8(3)); legal review pending"
      automated_cleanup: false
    deletion_mechanism:
      type: "api_endpoint"  # api_endpoint | admin_workflow | manual_ticket | none | unknown
      reference: "DELETE /api/v1/account"
      cascades_to_processors: "partial"  # yes | partial | no | unknown
    business_owner: "billing-lead@example.com"

third_party_processors:
  - name: "posthog"
    category: "analytics"
    sdk_packages: ["posthog-js", "posthog"]
    data_categories_shared: []
    dpa_signed: "unknown"  # yes | no | unknown (Rule 6(1)(f) contractual safeguard hint)
    region: "eu"
  - name: "razorpay"
    category: "payments"
    sdk_packages: ["razorpay"]
    data_categories_shared: ["customer_contact"]
    dpa_signed: "yes"
    region: "ap-south-1"

scanner_overrides:
  analytics_sinks:
    - "customTelemetry.trackEvent"
  allowlisted_non_pii_keys:
    - "theme"
    - "locale"
    - "sidebar_collapsed"
  ignore_paths:
    - "docs/**"
    - "fixtures/**"
```

### PW006 Validation Rules (MVP)
- **PW006-01 (Info):** No `.privward.yaml` found in repository root. *(Advisory only — explicitly notes it does NOT establish legal non-compliance.)*
- **PW006-02 (Low):** File exists but fails schema validation (syntax error, invalid enum, missing `schema_version`).
- **PW006-03 (Low):** `processes_personal_data: true` but `data_categories` is empty.
- **PW006-04 (Low):** Data category missing `purpose`, `storage_locations`, `retention_policy`, `deletion_mechanism`, or `business_owner`.
- **PW006-05 (Medium, advisory):** `third_party_processors` entry declares `dpa_signed: "no"` or `"unknown"` while receiving personal data (linked as advisory engineering reminder to Rule 6(1)(f) — *requires legal review*).
- **Post-MVP (PW006-06):** Code-to-inventory drift — e.g., scanner imports `mixpanel-browser` in code, but `mixpanel` is absent from `third_party_processors`.

---

## 4. Normalized Finding Schema (All Scanners → One Contract)

Every engine (Semgrep/Opengrep, Checkov, Gitleaks, PW006 validator) translates output into this single Pydantic model before reporting, DPDP mapping, SARIF export, or AI remediation.

### Schema (JSON / Pydantic v2 Representation)

```json
{
  "finding_id": "pw_f_9a4c2d81e0b7f312",
  "fingerprint": "sha256:4f1e...ab92",
  "rule_id": "PW001",
  "sub_rule_id": "PW001-PY-LOG-PII",
  "source_engine": "opengrep",
  "engine_rule_id": "privward.python.logging.pii-field-exposure",
  "title": "Potential personal data field passed to application logger",
  "category": "privacy",
  "severity": "medium",
  "confidence": "medium",
  "location": {
    "file_path": "apps/api/app/routers/auth.py",
    "start_line": 42,
    "end_line": 42,
    "start_column": 5,
    "end_column": 48,
    "symbol_context": "register_user"
  },
  "evidence": {
    "snippet": "logger.info(\"User registered email=%s\", user.email)",
    "redacted": false,
    "redaction_reason": null,
    "data_types_suspected": ["email"],
    "sink_type": "application_log"
  },
  "explanation": "Passing a field named `email` directly into `logger.info` may persist personal data in log sinks with broad access or 1-year retention.",
  "potential_impact": "If logs are shipped to third-party observability tools or stored unmasked, unintended exposure increases breach blast radius and complicates erasure workflows.",
  "suggested_remediation": "Log an opaque internal identifier (`user.id`) or apply a masking helper (e.g., `mask_email(user.email)`) before logging.",
  "legal_mappings": [
    {
      "dpdp_rule_id": "DPDP-R6-1A",
      "catalogue_version": "2026.12.1",
      "act_section": "Section 8(5)",
      "dpdp_rule": "Rule 6(1)(a)",
      "official_reference": "DPDP Act, 2023 (No. 22 of 2023), s.8(5); DPDP Rules, 2025, G.S.R. 846(E), Rule 6(1)(a)",
      "official_url": "https://www.meity.gov.in/data-protection-framework",
      "effective_date": "2027-05-13",
      "commencement_status": "enacted_not_yet_commenced",
      "legal_certainty": "requires_legal_interpretation",
      "applicability_status": "potentially_applicable",
      "relevance_note": "Masking, obfuscation, or tokenization of personal data in logs is one illustrative control to evaluate under reasonable security safeguards."
    }
  ],
  "applicability_status": "potentially_applicable",
  "technical_verification_status": "unverified_static_match",
  "remediation_status": "open",
  "suppressed": false,
  "suppression_reason": null,
  "scan_metadata": {
    "scan_id": "scan_20261229_150000_abcd",
    "timestamp_utc": "2026-12-29T09:30:00Z",
    "scanner_version": "0.1.0",
    "catalogue_version": "2026.12.1"
  }
}
```

### Enum Contracts (Strict)
- `category`: `privacy` | `security` | `iac_security` | `governance_config`
- `severity`: `critical` | `high` | `medium` | `low` | `info`
- `confidence`: `high` | `medium` | `low`
- `commencement_status`: `in_force` | `enacted_not_yet_commenced` | `repealed` | `amended` | `not_applicable`
- `legal_certainty`: `direct_statutory_text` | `engineering_mapping` | `requires_legal_interpretation` | `not_applicable`
- `applicability_status`: `applicable_general` | `potentially_applicable` | `conditional_third_schedule` | `not_dpdp_specific` | `needs_manual_review`
- `technical_verification_status`: `unverified_static_match` | `pattern_confirmed` | `needs_runtime_check` | `fix_proposed` | `fix_verified_resolved` | `fix_validation_failed` | `waived`
- `remediation_status`: `open` | `in_progress` | `resolved` | `accepted_risk` | `false_positive`

> **Evidence Redaction Rule:** For `PW005` (secrets) and checksum-verified literals (e.g., actual Aadhaar/PAN strings), `evidence.snippet` **must be redacted before** writing JSON, SARIF, Markdown, stdout, or transmitting to any LLM or API. Never store a raw secret in a security report!

> **Finding Fingerprint Formula:** `sha256(rule_id + sub_rule_id + normalized_rel_path + symbol_context + normalized_line_hash)` — line-number-shift tolerant so adding 5 blank lines at the top of a file doesn't look like a brand-new vulnerability in PR diffs (Post-MVP baseline comparison).

---

## 5. DPDP Rule Catalogue Schema (`rules/dpdp/v2026.12/catalogue.yaml`)

Each entry in `catalogue.yaml` contains **every required field** from Section 4 of the Master Prompt:

```yaml
schema_version: "1.0"
catalogue_version: "2026.12.1"
last_updated: "2026-12-29"
entries:
  - dpdp_rule_id: "DPDP-R6-1A"
    rule_id: "PW001"  # Linked technical rule (or list)
    rule_name: "Personal Data Exposure Prevention via Masking/Tokenization in Logs"
    description: >
      Encourages minimizing, masking, obfuscating, or tokenizing personal data
      before writing to application logs, reducing unauthorized exposure risk.
    technical_condition: >
      Static detection of expressions resembling personal-data fields passed to
      logging sinks without recognized masking, hashing, or redaction wrappers.
    applicable_languages: ["python", "javascript", "typescript"]
    severity: "medium"
    confidence: "medium"
    dpdp_act_section: "Section 8(5)"
    dpdp_rule: "Rule 6(1)(a)"
    official_gazette_reference: "DPDP Act, 2023 (Act No. 22 of 2023), s.8(5); DPDP Rules, 2025 (G.S.R. 846(E), Nov 13, 2025), Rule 6(1)(a); Commencement: G.S.R. 843(E)"
    official_url: "https://www.meity.gov.in/data-protection-framework"
    commencement_status: "enacted_not_yet_commenced"
    effective_date: "2027-05-13"
    applicability_conditions: >
      Applies to Data Fiduciaries processing digital personal data within scope
      of Section 3 of the DPDP Act, 2023 (excluding Section 17 exemptions).
      Note: Rule 6(1)(e) also requires retaining certain access logs for 1 year,
      so keeping raw unmasked PII in logs creates tension with minimization.
    legal_certainty_level: "requires_legal_interpretation"
    remediation_guidance: >
      Replace direct PII logging with internal opaque user IDs or apply a
      centralized redaction/masking filter. Ensure log sinks restrict access
      (Rule 6(1)(b)) and retain access logs per Rule 6(1)(e) / Rule 8(3).
    last_legal_review_date: null  # Set ONLY after qualified counsel sign-off
    rule_version: "1.0.0"
    penalty_context_note: "Failure to take reasonable security safeguards to prevent a personal data breach carries up to INR 250 crore under the Schedule (s.33). Static log match alone does NOT prove a breach or penalty."
    historical_versions: []
```

---

## 6. Initial DPDP Statutory Mapping Table (v2026.12 Draft — Pending Legal Review)

| Catalogue ID | Act Section | Rule (G.S.R. 846(E)) | Core Requirement (Summary) | Mapped Scanner Rules | Effective Date | Status (2026-12-29) | Legal Certainty |
|---|---|---|---|---|---|---|---|
| `DPDP-S8-GEN` | s.8 (general) | — | General Data Fiduciary responsibility for compliance & processor acts (s.8(1)–(3)) | PW006 (inventory ownership) | 2027-05-13 | Enacted, not commenced | `requires_legal_interpretation` |
| `DPDP-S8-4` | s.8(4) | Rule 6(1)(g) | Appropriate technical & organisational measures for effective observance | PW004, PW006 | 2027-05-13 | Enacted, not commenced | `engineering_mapping` |
| `DPDP-S8-5` / `DPDP-R6-1A` | s.8(5) | Rule 6(1)(a) | Reasonable security safeguards: encryption, obfuscation, masking, or virtual tokens | PW001, PW002, PW004 | 2027-05-13 | Enacted, not commenced | `requires_legal_interpretation` |
| `DPDP-R6-1B` | s.8(5) | Rule 6(1)(b) | Access control over computer resources holding personal data | PW004 (IAM/S3 ACL/public access) | 2027-05-13 | Enacted, not commenced | `engineering_mapping` |
| `DPDP-R6-1C` | s.8(5) | Rule 6(1)(c) | Visibility via logs, monitoring & review to detect unauthorized access | PW004 (S3/CloudTrail logging checks) | 2027-05-13 | Enacted, not commenced | `engineering_mapping` |
| `DPDP-R6-1D` | s.8(5) | Rule 6(1)(d) | Continued processing / backup measures if CIA is compromised | PW004 (S3 versioning / backup advisory) | 2027-05-13 | Enacted, not commenced | `requires_legal_interpretation` |
| `DPDP-R6-1E` | s.8(5) | Rule 6(1)(e) | Retain relevant logs & personal data for **1 year** (unless other law says otherwise) | PW006 (retention check), PW001 (don't log raw PII!) | 2027-05-13 | Enacted, not commenced | `direct_statutory_text` *(technical check indirect)* |
| `DPDP-R6-1F` | s.8(5) | Rule 6(1)(f) | Contractual safeguards binding Data Processors | PW003 (advisory), PW006 (`dpa_signed`) | 2027-05-13 | Enacted, not commenced | `requires_legal_interpretation` |
| `DPDP-S8-6` / `DPDP-R7` | s.8(6) | Rule 7(1)–(2) | Breach intimation: Data Principals & Board *without delay*; detailed report to Board **within 72 hours** | Advisory note only *(not statically verifiable in MVP)*; PW004/PW001 reduce breach risk | 2027-05-13 | Enacted, not commenced | `direct_statutory_text` *(scanner mapping indirect)* |
| `DPDP-S8-7` / `DPDP-R8-12` | s.8(7) | Rule 8(1)–(2) & Third Schedule | Erase personal data when purpose served / consent withdrawn; Third Schedule classes (e-comm ≥2 Cr, gaming ≥50 L, social ≥2 Cr) = 3 yrs inactivity + **48-hr prior notice** | PW006 (`retention_policy`, `deletion_mechanism`) | 2027-05-13 | Enacted, not commenced | `requires_legal_interpretation` (`conditional_third_schedule`) |
| `DPDP-R8-3` | s.8(7) / Rules | Rule 8(3) & Seventh Schedule | Minimum **1-year** retention of personal data, traffic data & processing logs for Seventh Schedule purposes, then erase | PW006 (tension check vs erasure) | 2027-05-13 | Enacted, not commenced | `direct_statutory_text` *(counsel must clarify scope for SaaS)* |
| `DPDP-S12` | s.12(1)–(3) | Rule 14 (*Rights of Data Principals*) | Data Principal right to correction, completion, updating, and erasure; 90-day grievance response SLA (Rule 14(3)), nomination (Rule 14(4)), identifier incl. email & mobile (Rule 14(5)) | PW006 (`deletion_mechanism` advisory) | 2027-05-13 | Enacted, not commenced | `requires_legal_interpretation` |
| `SEC-GEN-SECRET` | *Not DPDP-specific* | — | Hardcoded secrets & credentials — **general security finding**; becomes DPDP-relevant only if credential grants access to personal data | PW005 | N/A | `not_applicable` | `not_applicable` |

> **Important Honesty Check:**
> - **PW005 (Secrets)** is deliberately mapped to `SEC-GEN-SECRET` (`applicability_status: not_dpdp_specific`), per your product design requirement. We note that a leaked DB password *could* contribute to a breach under s.8(5), without claiming every hardcoded API key is a DPDP violation.
> - **Rule 14 reference under s.12:** Verified verbatim against `G.S.R. 846(E)` pp. 29–30 (`rules/dpdp/sources.yaml`, SHA-256 `eabc7d05...`). Legal applicability to specific SaaS flows still requires review by qualified Indian counsel (`last_legal_review_date: null`).
