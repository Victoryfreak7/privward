"""Tenant-scoped security findings query endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.auth import AuthContext, get_auth_context
from app.db.models import SecurityFinding
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.finding import FindingLocationResponse, FindingResponse
from app.schemas.scan import Confidence, RemediationStatus, Severity

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


def _to_response(finding: SecurityFinding) -> FindingResponse:
    return FindingResponse(
        id=finding.id,
        organization_id=finding.organization_id,
        scan_run_id=finding.scan_run_id,
        repository_id=finding.repository_id,
        scanner_finding_id=finding.scanner_finding_id,
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        sub_rule_id=finding.sub_rule_id,
        source_engine=finding.source_engine,
        engine_rule_id=finding.engine_rule_id,
        title=finding.title,
        category=finding.category,
        severity=finding.severity,
        confidence=finding.confidence,
        location=FindingLocationResponse(
            file_path=finding.file_path,
            start_line=finding.start_line,
            end_line=finding.end_line,
            start_column=finding.start_column,
            end_column=finding.end_column,
            symbol_context=finding.symbol_context,
        ),
        redacted_evidence=finding.redacted_evidence,
        evidence_redacted=finding.evidence_redacted,
        explanation=finding.explanation,
        potential_impact=finding.potential_impact,
        suggested_remediation=finding.suggested_remediation,
        legal_mappings_snapshot=finding.legal_mappings_snapshot,
        applicability_status=finding.applicability_status,
        verification_status=finding.verification_status,
        remediation_status=finding.remediation_status,
        suppressed=finding.suppressed,
        suppression_reason=finding.suppression_reason,
        created_at=finding.created_at,
    )


@router.get("", response_model=PaginatedResponse[FindingResponse])
def list_findings(
    severity: Annotated[Severity | None, Query()] = None,
    confidence: Annotated[Confidence | None, Query()] = None,
    rule_id: Annotated[str | None, Query(pattern=r"^PW\d{3}$")] = None,
    repo_id: Annotated[str | None, Query(max_length=36)] = None,
    status_filter: Annotated[RemediationStatus | None, Query(alias="status")] = None,
    scan_run_id: Annotated[str | None, Query(max_length=36)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> PaginatedResponse[FindingResponse]:
    """List findings strictly scoped to the caller's organization with filters."""
    filters = [SecurityFinding.organization_id == auth.organization_id]
    if severity is not None:
        filters.append(SecurityFinding.severity == severity.value)
    if confidence is not None:
        filters.append(SecurityFinding.confidence == confidence.value)
    if rule_id is not None:
        filters.append(SecurityFinding.rule_id == rule_id)
    if repo_id is not None:
        filters.append(SecurityFinding.repository_id == repo_id)
    if status_filter is not None:
        filters.append(SecurityFinding.remediation_status == status_filter.value)
    if scan_run_id is not None:
        filters.append(SecurityFinding.scan_run_id == scan_run_id)

    total = db.execute(select(func.count(SecurityFinding.id)).where(*filters)).scalar_one()
    rows = (
        db.execute(
            select(SecurityFinding)
            .where(*filters)
            .order_by(SecurityFinding.created_at.desc(), SecurityFinding.id.asc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    items = [_to_response(row) for row in rows]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: str,
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> FindingResponse:
    """Fetch a single finding strictly scoped to the caller's organization."""
    finding = db.execute(
        select(SecurityFinding).where(
            SecurityFinding.id == finding_id,
            SecurityFinding.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return _to_response(finding)
