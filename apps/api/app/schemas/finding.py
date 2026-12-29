"""Security finding response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import ConfigDict

from app.schemas.common import StrictSchema


class FindingLocationResponse(StrictSchema):
    file_path: str
    start_line: int
    end_line: int
    start_column: int | None
    end_column: int | None
    symbol_context: str | None


class FindingResponse(StrictSchema):
    model_config = ConfigDict(extra="forbid")

    id: str
    organization_id: str
    scan_run_id: str
    repository_id: str
    scanner_finding_id: str | None
    fingerprint: str
    rule_id: str
    sub_rule_id: str
    source_engine: str
    engine_rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    location: FindingLocationResponse
    redacted_evidence: str
    evidence_redacted: bool
    explanation: str
    potential_impact: str
    suggested_remediation: str
    legal_mappings_snapshot: list[dict[str, Any]]
    applicability_status: str
    verification_status: str
    remediation_status: str
    suppressed: bool
    suppression_reason: str | None
    created_at: datetime
