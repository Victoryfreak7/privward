"""Strict normalized scan-report ingestion and response schemas.

Matches ``packages/scanner``'s ``ScanReport`` JSON contract so CLI/CI output can be
ingested directly while enforcing redaction, path safety, and payload limits.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any

from pydantic import ConfigDict, Field, field_validator, model_validator

from app.schemas.common import StrictSchema

_RULE_ID_RE = re.compile(r"^PW\d{3}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_PR_NUMBER_RE = re.compile(r"^[0-9]{1,10}$")


class Category(StrEnum):
    PRIVACY = "privacy"
    SECURITY = "security"
    IAC_SECURITY = "iac_security"
    GOVERNANCE_CONFIG = "governance_config"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SourceEngine(StrEnum):
    OPENGREP = "opengrep"
    SEMGREP = "semgrep"
    CHECKOV = "checkov"
    GITLEAKS = "gitleaks"
    PRIVWARD_CONFIG = "privward_config"


class CommencementStatus(StrEnum):
    IN_FORCE = "in_force"
    ENACTED_NOT_YET_COMMENCED = "enacted_not_yet_commenced"
    REPEALED = "repealed"
    AMENDED = "amended"
    NOT_APPLICABLE = "not_applicable"


class LegalCertainty(StrEnum):
    DIRECT_STATUTORY_TEXT = "direct_statutory_text"
    ENGINEERING_MAPPING = "engineering_mapping"
    REQUIRES_LEGAL_INTERPRETATION = "requires_legal_interpretation"
    NOT_APPLICABLE = "not_applicable"


class ApplicabilityStatus(StrEnum):
    APPLICABLE_GENERAL = "applicable_general"
    POTENTIALLY_APPLICABLE = "potentially_applicable"
    CONDITIONAL_THIRD_SCHEDULE = "conditional_third_schedule"
    NOT_DPDP_SPECIFIC = "not_dpdp_specific"
    NEEDS_MANUAL_REVIEW = "needs_manual_review"


class TechnicalVerificationStatus(StrEnum):
    UNVERIFIED_STATIC_MATCH = "unverified_static_match"
    PATTERN_CONFIRMED = "pattern_confirmed"
    NEEDS_RUNTIME_CHECK = "needs_runtime_check"
    FIX_PROPOSED = "fix_proposed"
    FIX_VERIFIED_RESOLVED = "fix_verified_resolved"
    FIX_VALIDATION_FAILED = "fix_validation_failed"
    WAIVED = "waived"


class RemediationStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


def _normalize_relative_path(raw_path: str) -> str:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("file_path must be a non-empty relative path without NUL bytes.")
    posix = raw_path.replace("\\", "/")
    path = PurePosixPath(posix)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("file_path must stay relative to repository root.")
    return path.as_posix()


class LocationInput(StrictSchema):
    file_path: str = Field(min_length=1, max_length=1024)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_column: int | None = Field(default=None, ge=1)
    end_column: int | None = Field(default=None, ge=1)
    symbol_context: str | None = Field(default=None, max_length=255)

    @field_validator("file_path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return _normalize_relative_path(value)

    @model_validator(mode="after")
    def _validate_range(self) -> LocationInput:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line.")
        if (
            self.end_line == self.start_line
            and self.start_column is not None
            and self.end_column is not None
            and self.end_column < self.start_column
        ):
            raise ValueError("end_column must be >= start_column on the same line.")
        return self


class EvidenceInput(StrictSchema):
    snippet: str = Field(max_length=4000)
    redacted: bool = False
    redaction_reason: str | None = Field(default=None, max_length=255)
    data_types_suspected: list[str] = Field(default_factory=list, max_length=32)
    sink_type: str | None = Field(default=None, max_length=128)


class LegalMappingInput(StrictSchema):
    dpdp_rule_id: str = Field(min_length=1, max_length=64)
    catalogue_version: str = Field(min_length=1, max_length=32)
    act_section: str | None = Field(default=None, max_length=120)
    dpdp_rule: str | None = Field(default=None, max_length=120)
    official_reference: str = Field(max_length=500)
    official_url: str | None = Field(default=None, max_length=500)
    effective_date: date | None = None
    commencement_status: CommencementStatus
    legal_certainty: LegalCertainty
    applicability_status: ApplicabilityStatus
    relevance_note: str = Field(max_length=2000)

    @field_validator("official_url")
    @classmethod
    def _validate_url(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("https://"):
            raise ValueError("official_url must use https://")
        return value


class ScanMetadataInput(StrictSchema):
    scan_id: str = Field(min_length=1, max_length=120)
    timestamp_utc: datetime
    scanner_version: str = Field(min_length=1, max_length=64)
    catalogue_version: str | None = Field(default=None, max_length=64)


class ScanFindingInput(StrictSchema):
    finding_id: str = Field(pattern=r"^pw_f_[0-9a-f]{16}$")
    fingerprint: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    rule_id: str
    sub_rule_id: str = Field(min_length=1, max_length=128)
    source_engine: SourceEngine
    engine_rule_id: str = Field(min_length=1, max_length=255)
    title: str = Field(min_length=1, max_length=500)
    category: Category
    severity: Severity
    confidence: Confidence
    location: LocationInput
    evidence: EvidenceInput
    explanation: str = Field(max_length=4000)
    potential_impact: str = Field(max_length=4000)
    suggested_remediation: str = Field(max_length=4000)
    legal_mappings: list[LegalMappingInput] = Field(default_factory=list, max_length=20)
    applicability_status: ApplicabilityStatus
    technical_verification_status: TechnicalVerificationStatus = (
        TechnicalVerificationStatus.UNVERIFIED_STATIC_MATCH
    )
    remediation_status: RemediationStatus = RemediationStatus.OPEN
    suppressed: bool = False
    suppression_reason: str | None = Field(default=None, max_length=1000)
    scan_metadata: ScanMetadataInput

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError("rule_id must match PW### format.")
        return value

    @model_validator(mode="after")
    def _require_redaction_for_secrets(self) -> ScanFindingInput:
        if self.rule_id == "PW005" and not self.evidence.redacted:
            raise ValueError("PW005 secret findings must have evidence.redacted=true.")
        return self


class EngineSummaryInput(StrictSchema):
    engine: str = Field(min_length=1, max_length=64)
    version: str | None = Field(default=None, max_length=64)
    duration_ms: int = Field(default=0, ge=0)
    findings_count: int = Field(default=0, ge=0)


class SkippedSummaryInput(StrictSchema):
    symlinks: int = Field(default=0, ge=0)
    non_regular: int = Field(default=0, ge=0)
    ignored: int = Field(default=0, ge=0)
    oversized: int = Field(default=0, ge=0)
    binary: int = Field(default=0, ge=0)
    unreadable: int = Field(default=0, ge=0)
    limit_reached: bool = False


class NormalizedScanReportInput(StrictSchema):
    scan_id: str = Field(min_length=1, max_length=120)
    # Accepted for CLI compatibility but discarded server-side (never persisted).
    target_root: str | None = Field(default=None, max_length=1024)
    timestamp_utc: datetime
    scanner_version: str = Field(min_length=1, max_length=64)
    catalogue_version: str | None = Field(default=None, max_length=64)
    duration_ms: int = Field(ge=0)
    files_scanned: int = Field(ge=0)
    privacy_config_found: bool = False
    skipped: SkippedSummaryInput = Field(default_factory=SkippedSummaryInput)
    engines: list[EngineSummaryInput] = Field(default_factory=list, max_length=16)
    warnings: list[str] = Field(default_factory=list, max_length=100)
    summary_by_severity: dict[str, int] = Field(default_factory=dict)
    summary_by_rule: dict[str, int] = Field(default_factory=dict)
    findings: list[ScanFindingInput] = Field(default_factory=list)
    disclaimer: str = Field(
        default=(
            "PrivWard is an engineering tool, not legal advice or a DPDP compliance certification."
        ),
        max_length=500,
    )


class ScanIngestRequest(StrictSchema):
    repository_id: str = Field(min_length=1, max_length=36)
    commit_sha: str | None = Field(default=None, max_length=64)
    pr_number: str | None = Field(default=None, max_length=32)
    report: NormalizedScanReportInput

    @field_validator("commit_sha")
    @classmethod
    def _validate_commit_sha(cls, value: str | None) -> str | None:
        if value is not None and not _COMMIT_SHA_RE.match(value):
            raise ValueError("commit_sha must be 7-64 hex characters.")
        return value

    @field_validator("pr_number")
    @classmethod
    def _validate_pr_number(cls, value: str | None) -> str | None:
        if value is not None and not _PR_NUMBER_RE.match(value):
            raise ValueError("pr_number must be numeric.")
        return value


class ScanRunResponse(StrictSchema):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: str
    organization_id: str
    repository_id: str
    client_scan_id: str | None
    commit_sha: str | None
    pr_number: str | None
    status: str
    scanner_version: str
    catalogue_version: str | None
    files_scanned: int
    duration_ms: int
    privacy_config_found: bool
    summary_counts: dict[str, Any]
    started_at: datetime
    completed_at: datetime | None
