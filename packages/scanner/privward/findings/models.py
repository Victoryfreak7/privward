"""Strict Pydantic v2 schema for normalized PrivWard findings.

Matches ``docs/RULE_CATALOGUE.md`` Section 4 so every engine (Opengrep,
Checkov, Gitleaks, PW006 validator) emits one validated contract.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date, datetime
from enum import StrEnum
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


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


_RULE_ID_RE = re.compile(r"^PW\d{3}$")


def normalize_relative_path(raw_path: str) -> str:
    """Normalize a repository-relative path and reject traversal attempts."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("file_path must be a non-empty relative path without NUL bytes.")
    posix = raw_path.replace("\\", "/")
    path = PurePosixPath(posix)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"file_path must stay relative to repo root: {raw_path!r}")
    normalized = path.as_posix()
    if normalized == ".":
        return "."
    return normalized


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Location(_StrictModel):
    """Exact source-code or configuration location of a finding."""

    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_column: int | None = Field(default=None, ge=1)
    end_column: int | None = Field(default=None, ge=1)
    symbol_context: str | None = None

    @field_validator("file_path")
    @classmethod
    def _validate_file_path(cls, value: str) -> str:
        return normalize_relative_path(value)

    @model_validator(mode="after")
    def _validate_range(self) -> Location:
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


class Evidence(_StrictModel):
    """Redacted technical evidence extracted for a finding."""

    snippet: str
    redacted: bool = False
    redaction_reason: str | None = None
    data_types_suspected: tuple[str, ...] = ()
    sink_type: str | None = None


class LegalMapping(_StrictModel):
    """Traceable reference linking a finding to a DPDP catalogue entry."""

    dpdp_rule_id: str
    catalogue_version: str
    act_section: str | None = None
    dpdp_rule: str | None = None
    official_reference: str
    official_url: str | None = None
    effective_date: date | None = None
    commencement_status: CommencementStatus
    legal_certainty: LegalCertainty
    applicability_status: ApplicabilityStatus
    relevance_note: str


class ScanMetadata(_StrictModel):
    """Provenance metadata for the scan run that emitted this finding."""

    scan_id: str
    timestamp_utc: datetime
    scanner_version: str
    catalogue_version: str | None = None


class Finding(_StrictModel):
    """Unified normalized finding contract across all PrivWard engines."""

    finding_id: str = Field(pattern=r"^pw_f_[0-9a-f]{16}$")
    fingerprint: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    rule_id: str
    sub_rule_id: str
    source_engine: SourceEngine
    engine_rule_id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    location: Location
    evidence: Evidence
    explanation: str
    potential_impact: str
    suggested_remediation: str
    legal_mappings: tuple[LegalMapping, ...] = ()
    applicability_status: ApplicabilityStatus
    technical_verification_status: TechnicalVerificationStatus = (
        TechnicalVerificationStatus.UNVERIFIED_STATIC_MATCH
    )
    remediation_status: RemediationStatus = RemediationStatus.OPEN
    suppressed: bool = False
    suppression_reason: str | None = None
    scan_metadata: ScanMetadata

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError(f"rule_id must match PW### format, got: {value!r}")
        return value


def compute_fingerprint(
    *,
    rule_id: str,
    sub_rule_id: str,
    file_path: str,
    symbol_context: str | None,
    line_text: str,
) -> str:
    """Compute a whitespace- and line-shift-tolerant SHA-256 fingerprint."""
    rel_path = normalize_relative_path(file_path)
    normalized_line = " ".join(line_text.split())
    line_hash = hashlib.sha256(normalized_line.encode("utf-8")).hexdigest()
    material = "|".join(
        [
            rule_id,
            sub_rule_id,
            rel_path,
            symbol_context or "",
            line_hash,
        ]
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def make_finding_id(fingerprint: str) -> str:
    """Derive a stable short finding ID from a canonical fingerprint."""
    raw_hex = fingerprint.removeprefix("sha256:")
    if len(raw_hex) < 16:
        raise ValueError(f"Invalid fingerprint: {fingerprint!r}")
    return f"pw_f_{raw_hex[:16]}"
