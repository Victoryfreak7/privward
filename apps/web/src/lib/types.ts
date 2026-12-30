/**
 * Strict TypeScript mirror of FastAPI schemas under apps/api/app/schemas/.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Category =
  | "privacy"
  | "security"
  | "iac_security"
  | "governance_config";

export type SourceEngine =
  | "opengrep"
  | "semgrep"
  | "checkov"
  | "gitleaks"
  | "privward_config";

export type CommencementStatus =
  | "in_force"
  | "enacted_not_yet_commenced"
  | "repealed"
  | "amended"
  | "not_applicable";

export type LegalCertainty =
  | "direct_statutory_text"
  | "engineering_mapping"
  | "requires_legal_interpretation"
  | "not_applicable";

export type ApplicabilityStatus =
  | "applicable_general"
  | "potentially_applicable"
  | "conditional_third_schedule"
  | "not_dpdp_specific"
  | "needs_manual_review";

export type VerificationStatus =
  | "unverified_static_match"
  | "pattern_confirmed"
  | "needs_runtime_check"
  | "fix_proposed"
  | "fix_verified_resolved"
  | "fix_validation_failed"
  | "waived";

export type RemediationStatus =
  | "open"
  | "in_progress"
  | "resolved"
  | "accepted_risk"
  | "false_positive";

export type ScanStatus = "queued" | "running" | "completed" | "failed";

export type OrgRole = "owner" | "admin" | "developer" | "viewer";

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface HealthResponse {
  status: string;
  database: string;
}

export interface OrganizationResponse {
  id: string;
  name: string;
  slug: string;
  created_at: string;
}

export interface RepositoryResponse {
  id: string;
  organization_id: string;
  github_installation_id: string | null;
  full_name: string;
  default_branch: string;
  active: boolean;
  created_at: string;
}

export interface ScanSummaryCounts {
  total?: number;
  by_severity?: Record<string, number>;
  by_rule?: Record<string, number>;
}

export interface ScanRunResponse {
  id: string;
  organization_id: string;
  repository_id: string;
  client_scan_id: string | null;
  commit_sha: string | null;
  pr_number: string | null;
  status: ScanStatus | string;
  scanner_version: string;
  catalogue_version: string | null;
  files_scanned: number;
  duration_ms: number;
  privacy_config_found: boolean;
  summary_counts: ScanSummaryCounts;
  started_at: string;
  completed_at: string | null;
}

export interface FindingLocationResponse {
  file_path: string;
  start_line: number;
  end_line: number;
  start_column: number | null;
  end_column: number | null;
  symbol_context: string | null;
}

export interface LegalMappingSnapshot {
  dpdp_rule_id: string;
  catalogue_version: string;
  act_section: string | null;
  dpdp_rule: string | null;
  official_reference: string;
  official_url: string | null;
  effective_date: string | null;
  commencement_status: CommencementStatus | string;
  legal_certainty: LegalCertainty | string;
  applicability_status: ApplicabilityStatus | string;
  relevance_note: string;
}

export interface FindingResponse {
  id: string;
  organization_id: string;
  scan_run_id: string;
  repository_id: string;
  scanner_finding_id: string | null;
  fingerprint: string;
  rule_id: string;
  sub_rule_id: string;
  source_engine: SourceEngine | string;
  engine_rule_id: string;
  title: string;
  category: Category | string;
  severity: Severity | string;
  confidence: Confidence | string;
  location: FindingLocationResponse;
  redacted_evidence: string;
  evidence_redacted: boolean;
  explanation: string;
  potential_impact: string;
  suggested_remediation: string;
  legal_mappings_snapshot: LegalMappingSnapshot[];
  applicability_status: ApplicabilityStatus | string;
  verification_status: VerificationStatus | string;
  remediation_status: RemediationStatus | string;
  suppressed: boolean;
  suppression_reason: string | null;
  created_at: string;
}

export interface DpdpRuleResponse {
  dpdp_rule_id: string;
  rule_ids: string[];
  sub_rule_prefixes: string[];
  rule_name: string;
  description: string;
  technical_condition: string;
  applicable_languages: string[];
  severity: string;
  confidence: string;
  dpdp_act_section: string | null;
  dpdp_rule: string | null;
  official_gazette_reference: string;
  official_url: string | null;
  commencement_status: string;
  effective_date: string | null;
  applicability_status: string;
  applicability_conditions: string;
  legal_certainty_level: string;
  remediation_guidance: string;
  last_legal_review_date: string | null;
  rule_version: string;
  penalty_context_note: string | null;
}

export interface DpdpCatalogueResponse {
  schema_version: string;
  catalogue_version: string;
  last_updated: string;
  total: number;
  disclaimer: string;
  entries: DpdpRuleResponse[];
}

export type RemediationValidationState =
  | "verified_resolved"
  | "regression_detected"
  | "tests_failed"
  | "tests_skipped_none_found";

export type TestsStatus = "passed" | "failed" | "skipped_none_found";

export interface RemediationPreview {
  id: string;
  finding_id: string;
  rule_id: string;
  sub_rule_id: string;
  repository_full_name: string;
  file_path: string;
  line: number;
  title: string;
  source_label: string;
  validation_state: RemediationValidationState;
  tests_status: TestsStatus;
  before_count: number;
  after_count: number;
  new_regressions: number;
  explanation: string;
  test_notes: string;
  unified_diff: string;
  provider_label: string;
  created_at: string;
}

export type RemediationReviewDecision = "approved_for_manual_pr" | "rejected";

export interface RemediationAttemptResponse {
  id: string;
  organization_id: string;
  finding_id: string;
  llm_provider: string;
  model_name: string;
  proposed_diff: string;
  validation_status: string;
  validation_report: Record<string, unknown>;
  reviewed_by_user_id: string | null;
  created_at: string;
  human_review_required: boolean;
  auto_merge_allowed: boolean;
}

export interface GitHubInstallationStatusResponse {
  id: string;
  organization_id: string;
  installation_id: number;
  permissions_snapshot: Record<string, unknown>;
  created_at: string;
}

export interface GitHubStatusListResponse {
  permission_mode: string;
  items: GitHubInstallationStatusResponse[];
}

export interface GitHubOAuthStatusResponse {
  configured: boolean;
  provider: string;
  mode: string;
}

export interface GitHubOAuthStartResponse {
  authorization_url: string;
  expires_in_seconds: number;
}

export interface ApiConnectionConfig {
  apiUrl: string;
  sessionToken: string;
}

export type DataSourceMode = "preview" | "live" | "error";
