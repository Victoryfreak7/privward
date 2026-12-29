/**
 * OFFLINE PREVIEW SAMPLE DATA ONLY — NOT live customer telemetry.
 *
 * Built strictly from PrivWard's local synthetic fixtures:
 *   - fixtures/vulnerable-python/app/auth.py
 *   - fixtures/vulnerable-nextjs/src/components/ProfilePanel.tsx
 *   - fixtures/terraform-examples/insecure/main.tf
 *   - rules/dpdp/v2026.12/catalogue.yaml (v2026.12.1)
 *
 * Contains NO real personal data, NO real customer repos, and NO real secrets.
 */

import type {
  DpdpCatalogueResponse,
  FindingResponse,
  OrganizationResponse,
  RemediationPreview,
  RepositoryResponse,
  ScanRunResponse,
} from "./types";

const PREVIEW_ORG_ID = "org-preview-fixture";
const CATALOGUE_VERSION = "2026.12.1";

export const SAMPLE_ORGANIZATIONS: OrganizationResponse[] = [
  {
    id: PREVIEW_ORG_ID,
    name: "PrivWard Fixture Workspace (Offline Preview)",
    slug: "privward-fixture-preview",
    created_at: "2026-12-29T10:00:00Z",
  },
];

export const SAMPLE_REPOSITORIES: RepositoryResponse[] = [
  {
    id: "repo-vuln-python",
    organization_id: PREVIEW_ORG_ID,
    github_installation_id: null,
    full_name: "privward-fixtures/vulnerable-python",
    default_branch: "main",
    active: true,
    created_at: "2026-12-29T10:05:00Z",
  },
  {
    id: "repo-vuln-nextjs",
    organization_id: PREVIEW_ORG_ID,
    github_installation_id: null,
    full_name: "privward-fixtures/vulnerable-nextjs",
    default_branch: "main",
    active: true,
    created_at: "2026-12-29T10:06:00Z",
  },
  {
    id: "repo-tf-insecure",
    organization_id: PREVIEW_ORG_ID,
    github_installation_id: null,
    full_name: "privward-fixtures/terraform-examples-insecure",
    default_branch: "main",
    active: true,
    created_at: "2026-12-29T10:07:00Z",
  },
  {
    id: "repo-secure-python",
    organization_id: PREVIEW_ORG_ID,
    github_installation_id: null,
    full_name: "privward-fixtures/secure-python",
    default_branch: "main",
    active: true,
    created_at: "2026-12-29T10:08:00Z",
  },
];

export const SAMPLE_SCANS: ScanRunResponse[] = [
  {
    id: "scan-vuln-py-01",
    organization_id: PREVIEW_ORG_ID,
    repository_id: "repo-vuln-python",
    client_scan_id: "fixture-py-20261229",
    commit_sha: "ca4aedcd4d24467be1349817cde6d30941afebc4",
    pr_number: "42",
    status: "completed",
    scanner_version: "0.1.0",
    catalogue_version: CATALOGUE_VERSION,
    files_scanned: 1,
    duration_ms: 612,
    privacy_config_found: false,
    summary_counts: {
      total: 8,
      by_severity: { critical: 1, medium: 6, info: 1 },
      by_rule: { PW001: 4, PW003: 2, PW005: 1, PW006: 1 },
    },
    started_at: "2026-12-29T11:10:00Z",
    completed_at: "2026-12-29T11:10:01Z",
  },
  {
    id: "scan-vuln-next-01",
    organization_id: PREVIEW_ORG_ID,
    repository_id: "repo-vuln-nextjs",
    client_scan_id: "fixture-next-20261229",
    commit_sha: "ca4aedcd4d24467be1349817cde6d30941afebc4",
    pr_number: "18",
    status: "completed",
    scanner_version: "0.1.0",
    catalogue_version: CATALOGUE_VERSION,
    files_scanned: 1,
    duration_ms: 405,
    privacy_config_found: false,
    summary_counts: {
      total: 8,
      by_severity: { high: 1, medium: 6, info: 1 },
      by_rule: { PW001: 1, PW002: 3, PW003: 3, PW006: 1 },
    },
    started_at: "2026-12-29T11:12:00Z",
    completed_at: "2026-12-29T11:12:01Z",
  },
  {
    id: "scan-tf-insecure-01",
    organization_id: PREVIEW_ORG_ID,
    repository_id: "repo-tf-insecure",
    client_scan_id: "fixture-tf-20261229",
    commit_sha: "034e34056369aa3998a2af8f0efdec212a4eff0a",
    pr_number: null,
    status: "completed",
    scanner_version: "0.1.0",
    catalogue_version: CATALOGUE_VERSION,
    files_scanned: 1,
    duration_ms: 5420,
    privacy_config_found: false,
    summary_counts: {
      total: 3,
      by_severity: { critical: 1, high: 2 },
      by_rule: { PW004: 3 },
    },
    started_at: "2026-12-29T11:15:00Z",
    completed_at: "2026-12-29T11:15:05Z",
  },
  {
    id: "scan-secure-py-01",
    organization_id: PREVIEW_ORG_ID,
    repository_id: "repo-secure-python",
    client_scan_id: "fixture-sec-py-20261229",
    commit_sha: "034e34056369aa3998a2af8f0efdec212a4eff0a",
    pr_number: "9",
    status: "completed",
    scanner_version: "0.1.0",
    catalogue_version: CATALOGUE_VERSION,
    files_scanned: 2,
    duration_ms: 386,
    privacy_config_found: true,
    summary_counts: {
      total: 0,
      by_severity: {},
      by_rule: {},
    },
    started_at: "2026-12-29T11:18:00Z",
    completed_at: "2026-12-29T11:18:01Z",
  },
];

const MAPPING_R6_1A = {
  dpdp_rule_id: "DPDP-R6-1A",
  catalogue_version: CATALOGUE_VERSION,
  act_section: "Section 8(5)",
  dpdp_rule: "Rule 6(1)(a)",
  official_reference:
    "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(a); Commencement: G.S.R. 843(E)",
  official_url: "https://www.meity.gov.in/data-protection-framework",
  effective_date: "2027-05-13",
  commencement_status: "enacted_not_yet_commenced",
  legal_certainty: "requires_legal_interpretation",
  applicability_status: "potentially_applicable",
  relevance_note:
    "Applies where flagged fields or buckets carry personal data. Variable names alone do not prove personal data.",
};

const MAPPING_R6_1B = {
  dpdp_rule_id: "DPDP-R6-1B",
  catalogue_version: CATALOGUE_VERSION,
  act_section: "Section 8(5)",
  dpdp_rule: "Rule 6(1)(b)",
  official_reference:
    "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(b); Commencement: G.S.R. 843(E)",
  official_url: "https://www.meity.gov.in/data-protection-framework",
  effective_date: "2027-05-13",
  commencement_status: "enacted_not_yet_commenced",
  legal_certainty: "engineering_mapping",
  applicability_status: "potentially_applicable",
  relevance_note:
    "Public-access gaps or wildcard IAM policies weaken least-privilege access control for resources holding personal data.",
};

const MAPPING_R6_1E = {
  dpdp_rule_id: "DPDP-R6-1E",
  catalogue_version: CATALOGUE_VERSION,
  act_section: "Section 8(5)",
  dpdp_rule: "Rule 6(1)(e)",
  official_reference:
    "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(e); Commencement: G.S.R. 843(E)",
  official_url: "https://www.meity.gov.in/data-protection-framework",
  effective_date: "2027-05-13",
  commencement_status: "enacted_not_yet_commenced",
  legal_certainty: "direct_statutory_text",
  applicability_status: "potentially_applicable",
  relevance_note:
    "Rule 6(1)(e) requires retaining relevant logs for one year, increasing blast radius if raw personal data is logged.",
};

const MAPPING_R6_1F = {
  dpdp_rule_id: "DPDP-R6-1F",
  catalogue_version: CATALOGUE_VERSION,
  act_section: "Section 8(5)",
  dpdp_rule: "Rule 6(1)(f)",
  official_reference:
    "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(f); Commencement: G.S.R. 843(E)",
  official_url: "https://www.meity.gov.in/data-protection-framework",
  effective_date: "2027-05-13",
  commencement_status: "enacted_not_yet_commenced",
  legal_certainty: "requires_legal_interpretation",
  applicability_status: "potentially_applicable",
  relevance_note:
    "Static analysis cannot inspect signed DPAs or runtime consent banners; review processor payloads manually.",
};

const MAPPING_S8_GEN = {
  dpdp_rule_id: "DPDP-S8-GEN",
  catalogue_version: CATALOGUE_VERSION,
  act_section: "Section 8 (general)",
  dpdp_rule: null,
  official_reference:
    "DPDP Act, 2023 (No. 22 of 2023), s.8(1)-(3); Commencement: G.S.R. 843(E)",
  official_url: "https://www.indiacode.nic.in/handle/123456789/19875",
  effective_date: "2027-05-13",
  commencement_status: "enacted_not_yet_commenced",
  legal_certainty: "requires_legal_interpretation",
  applicability_status: "potentially_applicable",
  relevance_note:
    "Missing .privward.yaml metadata in Git does NOT prove legal non-compliance.",
};

const MAPPING_SECRET = {
  dpdp_rule_id: "SEC-GEN-SECRET",
  catalogue_version: CATALOGUE_VERSION,
  act_section: null,
  dpdp_rule: null,
  official_reference:
    "Not DPDP-specific (general software security hygiene; triage if credential accesses personal data under s.8(5))",
  official_url: null,
  effective_date: null,
  commencement_status: "not_applicable",
  legal_certainty: "not_applicable",
  applicability_status: "not_dpdp_specific",
  relevance_note:
    "Hardcoded credentials are general security weaknesses — NOT automatically classified as DPDP violations without human triage.",
};

export const SAMPLE_FINDINGS: FindingResponse[] = [
  {
    id: "pw_f_bef08a0c80b40568",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-py-01",
    repository_id: "repo-vuln-python",
    scanner_finding_id: "pw_f_bef08a0c80b40568",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000046",
    rule_id: "PW001",
    sub_rule_id: "PW001-PY-LOG-TAINT",
    source_engine: "opengrep",
    engine_rule_id: "privward.python.pw001.log-pii-taint",
    title: "Potential personal data (email) written to application log",
    category: "privacy",
    severity: "medium",
    confidence: "medium",
    location: {
      file_path: "app/auth.py",
      start_line: 46,
      end_line: 46,
      start_column: 5,
      end_column: 47,
      symbol_context: "handle_signup_vulnerable",
    },
    redacted_evidence: 'logger.info("User signed up email=%s", email)',
    evidence_redacted: true,
    explanation:
      "Intra-function taint flows from user.email to local variable email and into logger.info(). Application logs are frequently retained for 1+ year and forwarded to third-party observability sinks.",
    potential_impact:
      "Unmasked email addresses persist in log stores, widening breach exposure and complicating deletion requests.",
    suggested_remediation:
      "Log the opaque user.id or apply the existing mask_email(email) helper instead of emitting raw email addresses.",
    legal_mappings_snapshot: [MAPPING_R6_1A, MAPPING_R6_1E],
    applicability_status: "potentially_applicable",
    verification_status: "fix_proposed",
    remediation_status: "in_progress",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:10:01Z",
  },
  {
    id: "pw_f_py_line_41_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-py-01",
    repository_id: "repo-vuln-python",
    scanner_finding_id: "pw_f_py_line_41_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000041",
    rule_id: "PW001",
    sub_rule_id: "PW001-PY-LOG-TAINT",
    source_engine: "opengrep",
    engine_rule_id: "privward.python.pw001.log-pii-taint",
    title: "Cross-function tainted phone field passed to logger.warning",
    category: "privacy",
    severity: "medium",
    confidence: "medium",
    location: {
      file_path: "app/auth.py",
      start_line: 41,
      end_line: 41,
      start_column: 5,
      end_column: 41,
      symbol_context: "_write_audit_log",
    },
    redacted_evidence: 'logger.warning("audit_detail=%s", value)',
    evidence_redacted: true,
    explanation:
      "Opengrep --taint-intrafile traced user.phone from handle_signup_vulnerable() into _write_audit_log(value), reaching logger.warning().",
    potential_impact:
      "Raw phone numbers may accumulate in audit logs alongside security events without masking or field-level access controls.",
    suggested_remediation:
      "Pass an opaque identifier or redact/mask phone digits before forwarding to _write_audit_log().",
    legal_mappings_snapshot: [MAPPING_R6_1A, MAPPING_R6_1E],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:10:01Z",
  },
  {
    id: "pw_f_py_line_50_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-py-01",
    repository_id: "repo-vuln-python",
    scanner_finding_id: "pw_f_py_line_50_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000050",
    rule_id: "PW001",
    sub_rule_id: "PW001-PY-LOG-FSTRING",
    source_engine: "opengrep",
    engine_rule_id: "privward.python.pw001.log-pii-fstring",
    title: "Mobile number dictionary key interpolated into logger.error f-string",
    category: "privacy",
    severity: "medium",
    confidence: "medium",
    location: {
      file_path: "app/auth.py",
      start_line: 50,
      end_line: 50,
      start_column: 5,
      end_column: 61,
      symbol_context: "handle_signup_vulnerable",
    },
    redacted_evidence: 'logger.error(f"OTP failed for mobile=[REDACTED_EXPR]")',
    evidence_redacted: true,
    explanation:
      "An f-string directly interpolates payload['mobile'] into an error log message during an OTP failure path.",
    potential_impact:
      "Failed authentication error logs often trigger alerting pipelines, duplicating phone numbers into Slack/PagerDuty/SIEM tools.",
    suggested_remediation:
      "Emit a hashed or last-2-digit masked reference (or opaque request_id) instead of raw payload['mobile'].",
    legal_mappings_snapshot: [MAPPING_R6_1A, MAPPING_R6_1E],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:10:01Z",
  },
  {
    id: "pw_f_py_line_54_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-py-01",
    repository_id: "repo-vuln-python",
    scanner_finding_id: "pw_f_py_line_54_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000054",
    rule_id: "PW003",
    sub_rule_id: "PW003-PY-ANALYTICS-PII",
    source_engine: "opengrep",
    engine_rule_id: "privward.python.pw003.analytics-pii",
    title: "Email property sent to PostHog analytics event",
    category: "privacy",
    severity: "medium",
    confidence: "low",
    location: {
      file_path: "app/auth.py",
      start_line: 54,
      end_line: 58,
      start_column: 5,
      end_column: 6,
      symbol_context: "handle_signup_vulnerable",
    },
    redacted_evidence:
      'posthog.capture(user.id, "signup_completed", {"email": user.email, "plan": "starter"})',
    evidence_redacted: true,
    explanation:
      "Third-party analytics SDK call includes an 'email' key alongside event metadata. Static analysis cannot confirm consent state or signed DPA status.",
    potential_impact:
      "Transfers personal identifiers to an external analytics processor outside strictly necessary product telemetry.",
    suggested_remediation:
      "Remove 'email' from event properties, send only opaque distinct_id + non-PII flags (e.g., has_phone: True), and record processor DPA status in .privward.yaml.",
    legal_mappings_snapshot: [MAPPING_R6_1F],
    applicability_status: "potentially_applicable",
    verification_status: "needs_runtime_check",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:10:01Z",
  },
  {
    id: "pw_f_py_pw005_sample",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-py-01",
    repository_id: "repo-vuln-python",
    scanner_finding_id: "pw_f_py_pw005_sample",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000501",
    rule_id: "PW005",
    sub_rule_id: "PW005-GITLEAKS-REDACTED",
    source_engine: "gitleaks",
    engine_rule_id: "generic-api-key",
    title: "Synthetic redacted credential placeholder (preview only — no real key)",
    category: "security",
    severity: "critical",
    confidence: "high",
    location: {
      file_path: "config/settings.example.py",
      start_line: 14,
      end_line: 14,
      start_column: 1,
      end_column: 36,
      symbol_context: null,
    },
    redacted_evidence: "SERVICE_TOKEN = [REDACTED BY GITLEAKS ADAPTER]",
    evidence_redacted: true,
    explanation:
      "Illustrative PW005 record showing strict evidence redaction. PrivWard API rejects any PW005 ingestion where evidence.redacted is false.",
    potential_impact:
      "Hardcoded credentials in Git history can grant unintended access to databases or third-party processors.",
    suggested_remediation:
      "Rotate/revoke any real credential immediately, purge from Git history, and inject via environment variables or a secrets manager.",
    legal_mappings_snapshot: [MAPPING_SECRET],
    applicability_status: "not_dpdp_specific",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:10:01Z",
  },
  {
    id: "pw_f_next_line_23_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-next-01",
    repository_id: "repo-vuln-nextjs",
    scanner_finding_id: "pw_f_next_line_23_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000023",
    rule_id: "PW002",
    sub_rule_id: "PW002-JS-BROWSER-STORAGE",
    source_engine: "opengrep",
    engine_rule_id: "privward.js.pw002.browser-storage-pii",
    title: "Aadhaar identifier written to browser localStorage",
    category: "privacy",
    severity: "high",
    confidence: "high",
    location: {
      file_path: "src/components/ProfilePanel.tsx",
      start_line: 23,
      end_line: 23,
      start_column: 3,
      end_column: 48,
      symbol_context: "saveProfileVulnerable",
    },
    redacted_evidence: 'localStorage.setItem("aadhaar_number", [REDACTED_FIELD])',
    evidence_redacted: true,
    explanation:
      "Sensitive identity attribute key 'aadhaar_number' is persisted directly in window.localStorage, which is readable by any script executing on the origin.",
    potential_impact:
      "Any XSS vulnerability or malicious browser extension can exfiltrate stored identity numbers; values persist indefinitely across sessions.",
    suggested_remediation:
      "Keep identity attributes strictly server-side behind HttpOnly session cookies and render only masked last-4 digits from memory.",
    legal_mappings_snapshot: [MAPPING_R6_1A],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:12:01Z",
  },
  {
    id: "pw_f_next_line_21_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-next-01",
    repository_id: "repo-vuln-nextjs",
    scanner_finding_id: "pw_f_next_line_21_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000021",
    rule_id: "PW002",
    sub_rule_id: "PW002-JS-BROWSER-STORAGE",
    source_engine: "opengrep",
    engine_rule_id: "privward.js.pw002.browser-storage-pii",
    title: "Serialized user profile written to localStorage",
    category: "privacy",
    severity: "medium",
    confidence: "medium",
    location: {
      file_path: "src/components/ProfilePanel.tsx",
      start_line: 21,
      end_line: 21,
      start_column: 3,
      end_column: 55,
      symbol_context: "saveProfileVulnerable",
    },
    redacted_evidence: 'localStorage.setItem("user_profile", JSON.stringify(user))',
    evidence_redacted: true,
    explanation:
      "Full serialized user object (containing email, phone, fullName, aadhaar) is cached in localStorage.",
    potential_impact:
      "Persists unencrypted personal data on shared browsers and exposes the entire profile object to same-origin scripts.",
    suggested_remediation:
      "Cache only non-sensitive UI preferences (e.g., theme, sidebar_collapsed) in localStorage and fetch profile fields in React state as needed.",
    legal_mappings_snapshot: [MAPPING_R6_1A],
    applicability_status: "potentially_applicable",
    verification_status: "unverified_static_match",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:12:01Z",
  },
  {
    id: "pw_f_next_line_25_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-next-01",
    repository_id: "repo-vuln-nextjs",
    scanner_finding_id: "pw_f_next_line_25_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000025",
    rule_id: "PW001",
    sub_rule_id: "PW001-JS-LOG-TAINT",
    source_engine: "opengrep",
    engine_rule_id: "privward.js.pw001.log-pii-taint",
    title: "Raw user.email emitted via console.log",
    category: "privacy",
    severity: "medium",
    confidence: "medium",
    location: {
      file_path: "src/components/ProfilePanel.tsx",
      start_line: 25,
      end_line: 25,
      start_column: 3,
      end_column: 42,
      symbol_context: "saveProfileVulnerable",
    },
    redacted_evidence: 'console.log("Login failed", user.email)',
    evidence_redacted: true,
    explanation:
      "Client-side console.log emits user.email directly, which can also be captured by session-replay and frontend error trackers.",
    potential_impact:
      "Exposes user email addresses in browser developer consoles and third-party client telemetry capture tools.",
    suggested_remediation:
      "Log a boolean state or masked address using maskEmail(user.email) instead of raw user.email.",
    legal_mappings_snapshot: [MAPPING_R6_1A, MAPPING_R6_1E],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:12:01Z",
  },
  {
    id: "pw_f_next_line_29_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-next-01",
    repository_id: "repo-vuln-nextjs",
    scanner_finding_id: "pw_f_next_line_29_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000029",
    rule_id: "PW003",
    sub_rule_id: "PW003-JS-ANALYTICS-PII",
    source_engine: "opengrep",
    engine_rule_id: "privward.js.pw003.analytics-pii",
    title: "Sentry.setUser attaches email address to error reports",
    category: "privacy",
    severity: "medium",
    confidence: "low",
    location: {
      file_path: "src/components/ProfilePanel.tsx",
      start_line: 29,
      end_line: 29,
      start_column: 3,
      end_column: 47,
      symbol_context: "saveProfileVulnerable",
    },
    redacted_evidence: "Sentry.setUser({ id: user.id, email: user.email })",
    evidence_redacted: true,
    explanation:
      "Error monitoring SDK call binds user.email to every subsequent exception event. Requires runtime & DPA review.",
    potential_impact:
      "Attaches personal email addresses to error telemetry stored in a third-party processor.",
    suggested_remediation:
      "Pass only an opaque identifier (`Sentry.setUser({ id: user.id })`) unless counsel approves email processing with a signed DPA.",
    legal_mappings_snapshot: [MAPPING_R6_1F],
    applicability_status: "potentially_applicable",
    verification_status: "needs_runtime_check",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:12:01Z",
  },
  {
    id: "pw_f_tf_s3_enc_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-tf-insecure-01",
    repository_id: "repo-tf-insecure",
    scanner_finding_id: "pw_f_tf_s3_enc_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000401",
    rule_id: "PW004",
    sub_rule_id: "PW004-TF-CKV_AWS_145",
    source_engine: "checkov",
    engine_rule_id: "CKV_AWS_145",
    title: "S3 bucket lacks KMS encryption at rest (customer_kyc_docs)",
    category: "iac_security",
    severity: "high",
    confidence: "high",
    location: {
      file_path: "insecure/main.tf",
      start_line: 3,
      end_line: 5,
      start_column: 1,
      end_column: 2,
      symbol_context: "aws_s3_bucket.customer_kyc_docs",
    },
    redacted_evidence:
      'resource "aws_s3_bucket" "customer_kyc_docs" {\n  bucket = "privward-fixture-insecure-kyc"\n}',
    evidence_redacted: true,
    explanation:
      "Checkov detected an S3 bucket without aws_s3_bucket_server_side_encryption_configuration specifying KMS encryption.",
    potential_impact:
      "Stored KYC/document artifacts lack customer-managed key encryption and granular KMS key policies.",
    suggested_remediation:
      "Attach aws_s3_bucket_server_side_encryption_configuration using aws:kms, plus Block Public Access and server access logging.",
    legal_mappings_snapshot: [MAPPING_R6_1A],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:15:05Z",
  },
  {
    id: "pw_f_tf_iam_wild_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-tf-insecure-01",
    repository_id: "repo-tf-insecure",
    scanner_finding_id: "pw_f_tf_iam_wild_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000402",
    rule_id: "PW004",
    sub_rule_id: "PW004-TF-CKV_AWS_355",
    source_engine: "checkov",
    engine_rule_id: "CKV_AWS_355",
    title: "IAM policy grants wildcard Action '*' on Resource '*'",
    category: "iac_security",
    severity: "critical",
    confidence: "high",
    location: {
      file_path: "insecure/main.tf",
      start_line: 7,
      end_line: 19,
      start_column: 1,
      end_column: 2,
      symbol_context: "aws_iam_policy.overly_permissive",
    },
    redacted_evidence:
      'Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]',
    evidence_redacted: true,
    explanation:
      "Overly permissive wildcard IAM policy violates least-privilege access control across AWS resources.",
    potential_impact:
      "Any compromised principal attached to this policy gains unrestricted account-wide read/write/delete capabilities.",
    suggested_remediation:
      "Restrict Action to specific API calls (e.g., s3:GetObject) and scope Resource to explicit bucket/object ARNs.",
    legal_mappings_snapshot: [MAPPING_R6_1B],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:15:05Z",
  },
  {
    id: "pw_f_tf_s3_pub_demo",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-tf-insecure-01",
    repository_id: "repo-tf-insecure",
    scanner_finding_id: "pw_f_tf_s3_pub_demo",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000403",
    rule_id: "PW004",
    sub_rule_id: "PW004-TF-CKV2_AWS_6",
    source_engine: "checkov",
    engine_rule_id: "CKV2_AWS_6",
    title: "S3 bucket lacks aws_s3_bucket_public_access_block",
    category: "iac_security",
    severity: "high",
    confidence: "high",
    location: {
      file_path: "insecure/main.tf",
      start_line: 3,
      end_line: 5,
      start_column: 1,
      end_column: 2,
      symbol_context: "aws_s3_bucket.customer_kyc_docs",
    },
    redacted_evidence:
      'resource "aws_s3_bucket" "customer_kyc_docs" { /* no public_access_block */ }',
    evidence_redacted: true,
    explanation:
      "Bucket does not declare all four Block Public Access safeguards explicitly in Terraform.",
    potential_impact:
      "Accidental ACL or bucket-policy edits could expose KYC documents publicly.",
    suggested_remediation:
      "Add aws_s3_bucket_public_access_block with block_public_acls, block_public_policy, ignore_public_acls, and restrict_public_buckets set to true.",
    legal_mappings_snapshot: [MAPPING_R6_1B],
    applicability_status: "potentially_applicable",
    verification_status: "pattern_confirmed",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:15:05Z",
  },
  {
    id: "pw_f_py_pw006_missing",
    organization_id: PREVIEW_ORG_ID,
    scan_run_id: "scan-vuln-py-01",
    repository_id: "repo-vuln-python",
    scanner_finding_id: "pw_f_py_pw006_missing",
    fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000601",
    rule_id: "PW006",
    sub_rule_id: "PW006-01",
    source_engine: "privward_config",
    engine_rule_id: "PW006-01",
    title: "Missing .privward.yaml privacy inventory manifest",
    category: "governance_config",
    severity: "info",
    confidence: "high",
    location: {
      file_path: ".privward.yaml",
      start_line: 1,
      end_line: 1,
      start_column: null,
      end_column: null,
      symbol_context: null,
    },
    redacted_evidence: "missing: .privward.yaml",
    evidence_redacted: true,
    explanation:
      "Governance advisory only: repository has no .privward.yaml declaring data categories, retention periods, processors, or accountable owners.",
    potential_impact:
      "Teams lack version-controlled visibility into what personal data flows through this repository. Not itself proof of legal non-compliance.",
    suggested_remediation:
      "Add .privward.yaml listing data_categories, retention_policy, deletion_mechanism, and third_party_processors (or set processes_personal_data: false).",
    legal_mappings_snapshot: [MAPPING_S8_GEN],
    applicability_status: "potentially_applicable",
    verification_status: "unverified_static_match",
    remediation_status: "open",
    suppressed: false,
    suppression_reason: null,
    created_at: "2026-12-29T11:10:01Z",
  },
];

export const SAMPLE_REMEDIATIONS: RemediationPreview[] = [
  {
    id: "rem-demo-pw001-l46",
    finding_id: "pw_f_bef08a0c80b40568",
    rule_id: "PW001",
    sub_rule_id: "PW001-PY-LOG-TAINT",
    repository_full_name: "privward-fixtures/vulnerable-python",
    file_path: "app/auth.py",
    line: 46,
    title: "Replace raw email log with opaque user.id and existing mask_email()",
    source_label: "scripts/run_demo.sh (offline patch validation preview)",
    validation_state: "verified_resolved",
    tests_status: "skipped_none_found",
    before_count: 6,
    after_count: 5,
    new_regressions: 0,
    explanation:
      "Applies cleanly in a disposable temporary workspace. Target PW001 fingerprint on app/auth.py:46 disappeared on rescan with zero new findings introduced. Tests were explicitly reported as skipped because fixtures/vulnerable-python has no unit test suite.",
    test_notes:
      "python -m py_compile app/auth.py passed; targeted Opengrep rescan confirmed PW001 dropped from 4 to 3 on this fixture. Original repository was untouched.",
    provider_label: "Offline patch file (--patch-file, zero LLM calls)",
    created_at: "2026-12-29T11:20:00Z",
    unified_diff: `--- a/app/auth.py
+++ b/app/auth.py
@@ -44,4 +44,4 @@
 def handle_signup_vulnerable(user: UserProfile, payload: dict[str, Any]) -> None:
     email = user.email
-    logger.info("User signed up email=%s", email)  # EXPECTED: PW001 (intra-func taint)
+    logger.info("User signed up user_id=%s masked=%s", user.id, mask_email(email))`,
  },
  {
    id: "rem-demo-pw003-sentry",
    finding_id: "pw_f_next_line_29_demo",
    rule_id: "PW003",
    sub_rule_id: "PW003-JS-ANALYTICS-PII",
    repository_full_name: "privward-fixtures/vulnerable-nextjs",
    file_path: "src/components/ProfilePanel.tsx",
    line: 29,
    title: "Drop raw email from Sentry.setUser() context payload",
    source_label: "Illustrative offline preview (not executed against live app)",
    validation_state: "verified_resolved",
    tests_status: "passed",
    before_count: 7,
    after_count: 6,
    new_regressions: 0,
    explanation:
      "Illustrative example showing how a passing unit-test run plus clean rescan renders when a project includes tests. Confirm product support workflows do not depend on email inside Sentry user context before approving.",
    test_notes:
      "Illustrative preview: typecheck + component unit test passed; rescan confirms PW003-JS-ANALYTICS-PII resolved with zero regressions.",
    provider_label: "Illustrative preview (BYO key required for live AI proposals)",
    created_at: "2026-12-29T11:22:00Z",
    unified_diff: `--- a/src/components/ProfilePanel.tsx
+++ b/src/components/ProfilePanel.tsx
@@ -27,4 +27,4 @@
   mixpanel.track("checkout_started", { email: user.email, amount: 999 }); // EXPECTED: PW003
   posthog.capture("signed_up", { phone: user.phone, tier: "free" }); // EXPECTED: PW003
-  Sentry.setUser({ id: user.id, email: user.email }); // EXPECTED: PW003
+  Sentry.setUser({ id: user.id });`,
  },
  {
    id: "rem-demo-regression-example",
    finding_id: "pw_f_py_line_50_demo",
    rule_id: "PW001",
    sub_rule_id: "PW001-PY-LOG-FSTRING",
    repository_full_name: "privward-fixtures/vulnerable-python",
    file_path: "app/auth.py",
    line: 50,
    title: "Rejected proposal example: swapping f-string mobile log for user.phone",
    source_label: "Illustrative validation-gate example (regression_detected)",
    validation_state: "regression_detected",
    tests_status: "failed",
    before_count: 6,
    after_count: 7,
    new_regressions: 1,
    explanation:
      "Demonstrates PrivWard's honesty gate: a patch that suppresses one expression by introducing another PII sink (user.phone in logger.error) is rejected as regression_detected — never shown as 'Fixed!'.",
    test_notes:
      "Rescan flagged a new PW001 match on the replacement line; human review must reject or revise the diff.",
    provider_label: "Illustrative rejection example",
    created_at: "2026-12-29T11:25:00Z",
    unified_diff: `--- a/app/auth.py
+++ b/app/auth.py
@@ -48,4 +48,5 @@
     _write_audit_log(user.phone)
 
-    logger.error(f"OTP failed for mobile={payload['mobile']}")  # EXPECTED: PW001 (f-string key)
+    # Rejected: replacing one unmasked PII sink with another triggers regression_detected
+    logger.error("OTP failed for phone=%s", user.phone)`,
  },
];

export const SAMPLE_CATALOGUE: DpdpCatalogueResponse = {
  schema_version: "1.0",
  catalogue_version: CATALOGUE_VERSION,
  last_updated: "2026-12-29",
  total: 13,
  disclaimer:
    "Engineering review references only — NOT legal advice or DPDP compliance certification.",
  entries: [
    {
      dpdp_rule_id: "DPDP-S8-GEN",
      rule_ids: ["PW006"],
      sub_rule_prefixes: ["PW006-01", "PW006-02", "PW006-03"],
      rule_name: "General Data Fiduciary Responsibility & Accountability",
      description:
        "Tracks repository-level documentation of personal data categories, purposes, storage locations, processors, and accountable owners.",
      technical_condition:
        "Missing, unparseable, or empty .privward.yaml inventory manifest when processes_personal_data is not explicitly set to false.",
      applicable_languages: ["yaml", "config"],
      severity: "info",
      confidence: "high",
      dpdp_act_section: "Section 8 (general)",
      dpdp_rule: null,
      official_gazette_reference:
        "DPDP Act, 2023 (No. 22 of 2023), s.8(1)-(3); Commencement: G.S.R. 843(E)",
      official_url: "https://www.indiacode.nic.in/handle/123456789/19875",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Applies to Data Fiduciaries processing digital personal data within scope of Section 3 (excluding Section 17 exemptions). Missing config metadata in Git does NOT prove legal non-compliance.",
      legal_certainty_level: "requires_legal_interpretation",
      remediation_guidance:
        "Maintain a version-controlled .privward.yaml declaring data categories, processing purposes, storage locations, processors, retention, deletion mechanisms, and business owners.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Residual penalty up to INR 50 crore under Schedule for general non-compliance. Missing manifest alone does not prove a breach.",
    },
    {
      dpdp_rule_id: "DPDP-S8-4",
      rule_ids: ["PW004", "PW006"],
      sub_rule_prefixes: [],
      rule_name: "Technical and Organisational Measures",
      description:
        "Encourages documented, verifiable technical and organisational measures supporting effective observance of obligations across code and IaC.",
      technical_condition:
        "Fallback mapping for Terraform IaC misconfigurations and incomplete engineering privacy-inventory declarations.",
      applicable_languages: ["terraform", "yaml"],
      severity: "medium",
      confidence: "high",
      dpdp_act_section: "Section 8(4)",
      dpdp_rule: "Rule 6(1)(g)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(4); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(g); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Applies where the resource or repository handles digital personal data subject to the DPDP Act, 2023.",
      legal_certainty_level: "engineering_mapping",
      remediation_guidance:
        "Harden flagged infrastructure resources and keep .privward.yaml aligned with deployed storage and processor configurations.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Supports Rule 6 reasonable-safeguard governance; verify scope with counsel.",
    },
    {
      dpdp_rule_id: "DPDP-R6-1A",
      rule_ids: ["PW001", "PW002", "PW004"],
      sub_rule_prefixes: ["PW004-TF-CKV_AWS_19", "PW004-TF-CKV_AWS_145"],
      rule_name:
        "Data Security Safeguards — Encryption, Masking, Obfuscation, or Tokenization",
      description:
        "References baseline cryptographic and masking controls to protect personal data in logs, client-side storage, and cloud datastores.",
      technical_condition:
        "Static detection of PII-like expressions flowing into logs (PW001) or browser storage (PW002), or storage Terraform lacking encryption (PW004).",
      applicable_languages: ["python", "javascript", "typescript", "terraform"],
      severity: "medium",
      confidence: "medium",
      dpdp_act_section: "Section 8(5)",
      dpdp_rule: "Rule 6(1)(a)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(a); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Applies where flagged fields, browser keys, or cloud buckets actually carry personal data. Variable names alone do not prove personal data.",
      legal_certainty_level: "requires_legal_interpretation",
      remediation_guidance:
        "Encrypt stored data at rest (e.g., AWS KMS), avoid storing personal data in browser storage, and mask/redact or substitute opaque IDs in logs.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Failure to take reasonable security safeguards to prevent a personal data breach carries up to INR 250 crore under the Schedule (s.33).",
    },
    {
      dpdp_rule_id: "DPDP-R6-1B",
      rule_ids: ["PW004"],
      sub_rule_prefixes: [
        "PW004-TF-CKV_AWS_20",
        "PW004-TF-CKV_AWS_53",
        "PW004-TF-CKV_AWS_54",
        "PW004-TF-CKV_AWS_55",
        "PW004-TF-CKV_AWS_56",
        "PW004-TF-CKV_AWS_57",
        "PW004-TF-CKV_AWS_62",
        "PW004-TF-CKV_AWS_63",
        "PW004-TF-CKV_AWS_288",
        "PW004-TF-CKV_AWS_289",
        "PW004-TF-CKV_AWS_290",
        "PW004-TF-CKV_AWS_355",
        "PW004-TF-CKV2_AWS_6",
      ],
      rule_name: "Access Control for Computer Resources Holding Personal Data",
      description:
        "Flags public-access gaps on cloud storage and overly permissive wildcard IAM policies that weaken least-privilege access control.",
      technical_condition:
        "Checkov S3 public-access-block/ACL or IAM wildcard action/resource failure.",
      applicable_languages: ["terraform"],
      severity: "high",
      confidence: "high",
      dpdp_act_section: "Section 8(5)",
      dpdp_rule: "Rule 6(1)(b)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(b); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Intentionally public static-asset buckets containing zero personal data may be waived after review.",
      legal_certainty_level: "engineering_mapping",
      remediation_guidance:
        "Attach aws_s3_bucket_public_access_block with all four flags true and replace wildcard IAM actions/resources with least-privilege ARNs.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Up to INR 250 crore under Schedule (s.33) if failure leads to a personal data breach.",
    },
    {
      dpdp_rule_id: "DPDP-R6-1C",
      rule_ids: ["PW004"],
      sub_rule_prefixes: ["PW004-TF-CKV_AWS_18"],
      rule_name: "Visibility via Access Logs, Monitoring, and Review",
      description:
        "Checks whether cloud storage resources enable access logging to support detection, investigation, and remediation of unauthorized access.",
      technical_condition: "Checkov CKV_AWS_18 (missing S3 bucket access logging).",
      applicable_languages: ["terraform"],
      severity: "medium",
      confidence: "high",
      dpdp_act_section: "Section 8(5)",
      dpdp_rule: "Rule 6(1)(c)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(c); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Confirm whether equivalent visibility is already captured via CloudTrail S3 data events before waiving bucket server-access logging.",
      legal_certainty_level: "engineering_mapping",
      remediation_guidance:
        "Enable S3 server access logging (or CloudTrail data events) into a restricted, encrypted audit bucket with lifecycle retention.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Part of reasonable security safeguards under Section 8(5) / Rule 6.",
    },
    {
      dpdp_rule_id: "DPDP-R6-1D",
      rule_ids: ["PW004"],
      sub_rule_prefixes: ["PW004-TF-CKV_AWS_21", "PW004-TF-CKV_AWS_144"],
      rule_name: "Continued Processing and Data Backups",
      description:
        "Encourages versioning and resilience measures so processing can continue if confidentiality, integrity, or availability is compromised.",
      technical_condition:
        "Checkov S3 versioning (CKV_AWS_21) or replication (CKV_AWS_144) check.",
      applicable_languages: ["terraform"],
      severity: "low",
      confidence: "medium",
      dpdp_act_section: "Section 8(5)",
      dpdp_rule: "Rule 6(1)(d)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(d); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Rule 6(1)(d) does not mandate AWS cross-region replication specifically; evaluate alternative backup controls before treating CKV_AWS_144 as required.",
      legal_certainty_level: "requires_legal_interpretation",
      remediation_guidance:
        "Enable bucket versioning and document backup/restore procedures for buckets holding personal data.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Advisory mapping; verify backup SLA needs with security & counsel.",
    },
    {
      dpdp_rule_id: "DPDP-R6-1E",
      rule_ids: ["PW001", "PW006"],
      sub_rule_prefixes: ["PW006-04"],
      rule_name: "One-Year Retention of Relevant Logs and Personal Data",
      description:
        "Highlights the 1-year log retention requirement under Rule 6(1)(e) and its tension with logging raw unmasked personal data (PW001).",
      technical_condition:
        "PII-like fields flowing into logs (PW001) or missing retention_policy in .privward.yaml (PW006-04).",
      applicable_languages: ["python", "javascript", "typescript", "yaml"],
      severity: "low",
      confidence: "medium",
      dpdp_act_section: "Section 8(5)",
      dpdp_rule: "Rule 6(1)(e)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(e); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Requires retaining relevant logs and personal data for one year unless other law requires otherwise; counsel should harmonize with erasure duties.",
      legal_certainty_level: "direct_statutory_text",
      remediation_guidance:
        "Avoid writing raw personal data into app logs and declare explicit retention_policy periods in .privward.yaml (default >= 365 days for logs).",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Technical check is indirect; legal interpretation required for log contents.",
    },
    {
      dpdp_rule_id: "DPDP-R6-1F",
      rule_ids: ["PW003", "PW006"],
      sub_rule_prefixes: ["PW006-05"],
      rule_name: "Data Processor Contractual Security Safeguards",
      description:
        "Flags suspicious third-party SDK data flows and undeclared/unsigned DPA status for third-party processors receiving personal data.",
      technical_condition:
        "Analytics/telemetry SDK calls carrying PII-like keys (PW003) or third_party_processors entries with dpa_signed != 'yes' (PW006-05).",
      applicable_languages: ["python", "javascript", "typescript", "yaml"],
      severity: "medium",
      confidence: "low",
      dpdp_act_section: "Section 8(5)",
      dpdp_rule: "Rule 6(1)(f)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(5); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 6(1)(f); Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Static analysis cannot inspect signed contracts or runtime consent banners; PW003 hits require runtime verification and legal confirmation.",
      legal_certainty_level: "requires_legal_interpretation",
      remediation_guidance:
        "Minimize personal data sent to external SDKs, confirm active consent basis, and record DPA verification status for each processor in .privward.yaml.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Advisory engineering cue; confirm processor contract terms with counsel.",
    },
    {
      dpdp_rule_id: "DPDP-R7",
      rule_ids: [],
      sub_rule_prefixes: [],
      rule_name: "Personal Data Breach Intimation (Without Delay / 72 Hours)",
      description:
        "Reference entry documenting breach notification obligations to affected Data Principals and the Data Protection Board of India.",
      technical_condition:
        "Not directly verifiable via static source-code analysis in MVP. Included in catalogue for completeness and future incident-readiness checks.",
      applicable_languages: [],
      severity: "info",
      confidence: "high",
      dpdp_act_section: "Section 8(6)",
      dpdp_rule: "Rule 7(1)-(2)",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(6); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 7; Commencement: G.S.R. 843(E)",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "needs_manual_review",
      applicability_conditions:
        "Triggered upon awareness of a personal data breach; requires operational runbooks outside static code scanning.",
      legal_certainty_level: "direct_statutory_text",
      remediation_guidance:
        "Maintain incident-response playbooks supporting immediate notice and a detailed DPBI update within 72 hours.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Failure to notify breaches carries up to INR 200 crore under Schedule (s.33).",
    },
    {
      dpdp_rule_id: "DPDP-R8-12",
      rule_ids: ["PW006"],
      sub_rule_prefixes: ["PW006-04"],
      rule_name:
        "Erasure When Specified Purpose Is No Longer Served (Third Schedule)",
      description:
        "Encourages explicit retention and deletion definitions for data categories, noting Third Schedule inactivity timelines and 48-hour prior notice.",
      technical_condition:
        "Missing retention_policy or deletion_mechanism inside .privward.yaml.",
      applicable_languages: ["yaml"],
      severity: "low",
      confidence: "medium",
      dpdp_act_section: "Section 8(7)",
      dpdp_rule: "Rule 8(1)-(2) & Third Schedule",
      official_gazette_reference:
        "DPDP Act, 2023, s.8(7); DPDP Rules, 2025 (G.S.R. 846(E)), Rule 8(1)-(2) & Third Schedule",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "conditional_third_schedule",
      applicability_conditions:
        "Fixed 3-year inactivity + 48-hour notice applies to large Third Schedule classes (e-commerce >=2 Cr, online gaming >=50 L, social media >=2 Cr users in India).",
      legal_certainty_level: "requires_legal_interpretation",
      remediation_guidance:
        "Declare retention periods and deletion mechanisms (including cascade to processors) in .privward.yaml and verify Third Schedule applicability.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Conditional statutory threshold — verify entity classification with counsel.",
    },
    {
      dpdp_rule_id: "DPDP-R8-3",
      rule_ids: ["PW006"],
      sub_rule_prefixes: ["PW006-04"],
      rule_name:
        "Minimum One-Year Processing/Traffic Log Retention (Seventh Schedule)",
      description:
        "Notes minimum 1-year retention of personal data, associated traffic data, and processing logs for Seventh Schedule purposes prior to erasure.",
      technical_condition: "Missing retention_policy metadata in .privward.yaml (PW006-04).",
      applicable_languages: ["yaml"],
      severity: "info",
      confidence: "medium",
      dpdp_act_section: "Section 8(7)",
      dpdp_rule: "Rule 8(3) & Seventh Schedule",
      official_gazette_reference:
        "DPDP Rules, 2025 (G.S.R. 846(E)), Rule 8(3) & Seventh Schedule",
      official_url: "https://www.meity.gov.in/data-protection-framework",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Harmonize mandatory 1-year retention with erasure workflows once the specified purpose ends.",
      legal_certainty_level: "direct_statutory_text",
      remediation_guidance:
        "Document legal/audit retention minimums explicitly inside retention_policy so automated deletion jobs do not prematurely purge required logs.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Advisory governance check; no automated runtime enforcement verification.",
    },
    {
      dpdp_rule_id: "DPDP-S12",
      rule_ids: ["PW006"],
      sub_rule_prefixes: ["PW006-04"],
      rule_name: "Data Principal Right to Correction and Erasure",
      description:
        "Prompts teams to document deletion mechanisms supporting user correction, completion, updating, and erasure requests.",
      technical_condition:
        "Missing deletion_mechanism in .privward.yaml data_categories (PW006-04).",
      applicable_languages: ["yaml"],
      severity: "low",
      confidence: "medium",
      dpdp_act_section: "Section 12(1)-(3)",
      dpdp_rule: "Pending primary PDF clause verification",
      official_gazette_reference:
        "DPDP Act, 2023 (No. 22 of 2023), s.12; Commencement: G.S.R. 843(E)",
      official_url: "https://www.indiacode.nic.in/handle/123456789/19875",
      commencement_status: "enacted_not_yet_commenced",
      effective_date: "2027-05-13",
      applicability_status: "potentially_applicable",
      applicability_conditions:
        "Exact companion Rule clause number in G.S.R. 846(E) must be verified against the primary Gazette PDF before commercial launch.",
      legal_certainty_level: "requires_legal_interpretation",
      remediation_guidance:
        "Document an API endpoint, admin workflow, or ticket process for correction and erasure requests (and note processor cascade status).",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note:
        "Absence of a documented endpoint in Git does not prove inability to honor s.12 requests.",
    },
    {
      dpdp_rule_id: "SEC-GEN-SECRET",
      rule_ids: ["PW005"],
      sub_rule_prefixes: [],
      rule_name: "General Security Finding — Exposed Credentials & Secrets",
      description:
        "Hardcoded credentials represent a general security weakness; they are NOT automatically classified as DPDP violations without human triage.",
      technical_condition:
        "Gitleaks pattern/entropy secret match inside repository files.",
      applicable_languages: [
        "python",
        "javascript",
        "typescript",
        "terraform",
        "yaml",
        "json",
        "other",
      ],
      severity: "critical",
      confidence: "high",
      dpdp_act_section: null,
      dpdp_rule: null,
      official_gazette_reference:
        "Not DPDP-specific (general software security hygiene; triage if credential accesses personal data under s.8(5))",
      official_url: null,
      commencement_status: "not_applicable",
      effective_date: null,
      applicability_status: "not_dpdp_specific",
      applicability_conditions:
        "Evaluate DPDP relevance only if the exposed credential grants access to personal-data datastores or processors.",
      legal_certainty_level: "not_applicable",
      remediation_guidance:
        "Rotate/revoke the credential, purge it from Git history, and inject via environment variables or a secrets manager.",
      last_legal_review_date: null,
      rule_version: "1.0.0",
      penalty_context_note: null,
    },
  ],
};

/**
 * Exact measured benchmark snapshot copied from docs/EVALUATION.md (2026-12-29).
 * Never conflate synthetic fixture accuracy with real-world OSS precision/recall.
 */
export const EVALUATION_ROWS = [
  {
    cohort: "Synthetic reference fixtures",
    detail: "4 fixture suites (scripts/eval_fixtures.py) — synthetic only, NOT real-world accuracy",
    files: "4 suites",
    duration: "1,403 ms",
    pw001_003: "13 TP / 0 FP / 0 FN",
    precision: "100.0% (synthetic)",
    recallNote: "100.0% (synthetic only)",
  },
  {
    cohort: "In-sample OSS — before tuning",
    detail: "8 FastAPI/Next.js repos at commit ca4aedc (PW001–PW003)",
    files: "1,592 files",
    duration: "7,196 ms",
    pw001_003: "6 hits (2 TP / 4 FP)",
    precision: "33.3% (2/6 PW001)",
    recallNote: "Unknown (unlabeled)",
  },
  {
    cohort: "In-sample OSS — after PW001 tuning",
    detail: "Same 8 repos at commit 034e340 (4 FP patterns removed, 0 TPs lost)",
    files: "1,592 files",
    duration: "8,437 ms",
    pw001_003: "2 hits (2 TP / 0 FP)",
    precision: "100.0% (2/2 in-sample*)",
    recallNote: "Unknown (unlabeled)",
  },
  {
    cohort: "Out-of-sample OSS — 3 unseen apps",
    detail: "fief, taxonomy, umami (commit 034e340 untouched)",
    files: "2,543 files",
    duration: "8,908 ms",
    pw001_003: "0 hits (0 TP / 0 FP)",
    precision: "N/A (0/0 hits)",
    recallNote: "Unknown (unlabeled)",
  },
  {
    cohort: "Out-of-sample OSS — 2 Terraform modules (before staging fix)",
    detail: "terraform-aws-s3-bucket & terraform-aws-iam (PW004 Checkov per-dir)",
    files: "282 files (204 .tf)",
    duration: "286,997 ms",
    pw001_003: "54 PW004 hits (18 CKV_TF_1)",
    precision: "Not scored (module noise)",
    recallNote: "Unknown (unlabeled)",
  },
  {
    cohort: "All 13 repos — after §9 Checkov staging & gap closure",
    detail: "Single-dir Checkov (3.31× faster) + PW001 OTP & PW002 auth-token rules",
    files: "4,417 files",
    duration: "87,091 ms (IaC)",
    pw001_003: "8 hits (6 TP / 2 test FP)",
    precision: "75.0% overall (6/6 prod*)",
    recallNote: "Unknown (unlabeled)",
  },
] as const;

export const GITHUB_ACTION_YAML = `name: PrivWard Privacy & Security Scan

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  privward:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run PrivWard scan
        uses: Victoryfreak7/privward/integrations/github-action@main
        with:
          path: "."
          fail-on: "high"
          sarif-output: "privward-results.sarif"
          markdown-output: "privward-summary.md"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: privward-results.sarif`;

export const RBAC_MATRIX = [
  {
    role: "owner",
    description: "Organization owner with full tenant governance and token lifecycle control.",
    permissions: [
      "Read organizations, repos, scans, findings",
      "Register repositories & ingest scan reports",
      "Manage org members, roles, and billing (planned)",
    ],
  },
  {
    role: "admin",
    description: "Engineering lead managing integrations, repository registration, and policies.",
    permissions: [
      "Read organizations, repos, scans, findings",
      "Register repositories & ingest scan reports",
      "Manage GitHub App repo selection (planned)",
    ],
  },
  {
    role: "developer",
    description: "Day-to-day engineer triaging findings and running CI scans.",
    permissions: [
      "Read organizations, repos, scans, findings",
      "Register repositories & ingest scan reports",
      "Review proposed diffs (never auto-merges)",
    ],
  },
  {
    role: "viewer",
    description: "Read-only access for reviewers, auditors, or external stakeholders.",
    permissions: [
      "Read organizations, repos, scans, findings",
      "View DPDP rule catalogue references",
      "Cannot create repos or ingest scans (403)",
    ],
  },
] as const;
