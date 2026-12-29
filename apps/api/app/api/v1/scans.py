"""Tenant-scoped scan ingestion and retrieval endpoints."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.auth import AuthContext, Role, get_auth_context, require_role
from app.core.config import Settings
from app.db.models import Repository, ScanRun, SecurityFinding
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.scan import ScanIngestRequest, ScanRunResponse, ScanStatus

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])

_WRITE_ROLES = require_role(Role.OWNER, Role.ADMIN, Role.DEVELOPER)


@router.post("", response_model=ScanRunResponse, status_code=status.HTTP_201_CREATED)
def ingest_scan(
    payload: ScanIngestRequest,
    request: Request,
    auth: AuthContext = Depends(_WRITE_ROLES),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> ScanRunResponse:
    """Ingest a normalized, redacted scan report for a tenant-owned repository."""
    settings: Settings = request.app.state.settings
    if len(payload.report.findings) > settings.max_findings_per_scan:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Scan report exceeds maximum of {settings.max_findings_per_scan} findings.",
        )

    repo = db.execute(
        select(Repository).where(
            Repository.id == payload.repository_id,
            Repository.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if repo is None:
        # Never disclose whether repository_id belongs to another organization.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found.",
        )

    report = payload.report
    severity_counts = Counter(item.severity.value for item in report.findings)
    rule_counts = Counter(item.rule_id for item in report.findings)
    summary_counts = {
        "total": len(report.findings),
        "by_severity": dict(severity_counts),
        "by_rule": dict(rule_counts),
    }

    now = datetime.now(UTC)
    started_at = report.timestamp_utc
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=UTC)

    scan_run = ScanRun(
        organization_id=auth.organization_id,
        repository_id=repo.id,
        client_scan_id=report.scan_id,
        commit_sha=payload.commit_sha,
        pr_number=payload.pr_number,
        status=ScanStatus.COMPLETED.value,
        scanner_version=report.scanner_version,
        catalogue_version=report.catalogue_version,
        files_scanned=report.files_scanned,
        duration_ms=report.duration_ms,
        privacy_config_found=report.privacy_config_found,
        summary_counts=summary_counts,
        started_at=started_at,
        completed_at=now,
    )
    db.add(scan_run)
    db.flush()

    for finding_input in report.findings:
        finding = SecurityFinding(
            organization_id=auth.organization_id,
            scan_run_id=scan_run.id,
            repository_id=repo.id,
            scanner_finding_id=finding_input.finding_id,
            fingerprint=finding_input.fingerprint,
            rule_id=finding_input.rule_id,
            sub_rule_id=finding_input.sub_rule_id,
            source_engine=finding_input.source_engine.value,
            engine_rule_id=finding_input.engine_rule_id,
            title=finding_input.title,
            category=finding_input.category.value,
            severity=finding_input.severity.value,
            confidence=finding_input.confidence.value,
            file_path=finding_input.location.file_path,
            start_line=finding_input.location.start_line,
            end_line=finding_input.location.end_line,
            start_column=finding_input.location.start_column,
            end_column=finding_input.location.end_column,
            symbol_context=finding_input.location.symbol_context,
            redacted_evidence=finding_input.evidence.snippet,
            evidence_redacted=finding_input.evidence.redacted,
            explanation=finding_input.explanation,
            potential_impact=finding_input.potential_impact,
            suggested_remediation=finding_input.suggested_remediation,
            legal_mappings_snapshot=[
                mapping.model_dump(mode="json") for mapping in finding_input.legal_mappings
            ],
            applicability_status=finding_input.applicability_status.value,
            verification_status=finding_input.technical_verification_status.value,
            remediation_status=finding_input.remediation_status.value,
            suppressed=finding_input.suppressed,
            suppression_reason=finding_input.suppression_reason,
        )
        db.add(finding)

    record_audit_event(
        db,
        auth,
        action="scan.ingested",
        resource_type="scan_run",
        resource_id=scan_run.id,
        metadata={
            "repository_id": repo.id,
            "commit_sha": payload.commit_sha,
            "findings_count": len(report.findings),
            "scanner_version": report.scanner_version,
        },
    )
    db.commit()
    db.refresh(scan_run)
    return ScanRunResponse.model_validate(scan_run)


@router.get("", response_model=PaginatedResponse[ScanRunResponse])
def list_scans(
    repository_id: Annotated[str | None, Query(max_length=36)] = None,
    status_filter: Annotated[ScanStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> PaginatedResponse[ScanRunResponse]:
    """List scan runs strictly belonging to the caller's organization."""
    filters = [ScanRun.organization_id == auth.organization_id]
    if repository_id is not None:
        filters.append(ScanRun.repository_id == repository_id)
    if status_filter is not None:
        filters.append(ScanRun.status == status_filter.value)

    total = db.execute(select(func.count(ScanRun.id)).where(*filters)).scalar_one()
    rows = (
        db.execute(
            select(ScanRun)
            .where(*filters)
            .order_by(ScanRun.started_at.desc(), ScanRun.id.asc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    items = [ScanRunResponse.model_validate(scan) for scan in rows]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get("/{scan_id}", response_model=ScanRunResponse)
def get_scan(
    scan_id: str,
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> ScanRunResponse:
    """Fetch a single scan run scoped strictly to the caller's organization."""
    scan_run = db.execute(
        select(ScanRun).where(
            ScanRun.id == scan_id,
            ScanRun.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if scan_run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan run not found.")
    return ScanRunResponse.model_validate(scan_run)
