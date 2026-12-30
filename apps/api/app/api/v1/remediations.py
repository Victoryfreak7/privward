"""Tenant-scoped remediation draft and human-review endpoints (never auto-merges)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.auth import AuthContext, Role, get_auth_context, require_role
from app.db.models import RemediationAttempt, Repository, SecurityFinding
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.remediation import (
    RemediationCreateRequest,
    RemediationDraftPrPreviewResponse,
    RemediationResponse,
    RemediationReviewDecision,
    RemediationReviewRequest,
)

router = APIRouter(prefix="/api/v1/remediations", tags=["remediations"])

_WRITE_ROLES = require_role(Role.OWNER, Role.ADMIN, Role.DEVELOPER)
_REVIEW_ROLES = require_role(Role.OWNER, Role.ADMIN)


@router.post("", response_model=RemediationResponse, status_code=status.HTTP_201_CREATED)
def create_remediation(
    payload: RemediationCreateRequest,
    auth: AuthContext = Depends(_WRITE_ROLES),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> RemediationResponse:
    """Create a draft remediation record for human review (never executes or auto-merges)."""
    finding = db.execute(
        select(SecurityFinding).where(
            SecurityFinding.id == payload.finding_id,
            SecurityFinding.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if finding is None:
        # Never disclose whether finding_id exists in another organization.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )

    attempt = RemediationAttempt(
        organization_id=auth.organization_id,
        finding_id=finding.id,
        llm_provider=payload.llm_provider,
        model_name=payload.model_name,
        proposed_diff=payload.proposed_diff,
        validation_status="pending_review",
        validation_report=payload.validation_report,
        reviewed_by_user_id=None,
    )
    db.add(attempt)
    db.flush()

    record_audit_event(
        db,
        auth,
        action="remediation.created",
        resource_type="remediation_attempt",
        resource_id=attempt.id,
        metadata={
            "finding_id": finding.id,
            "llm_provider": payload.llm_provider,
            "model_name": payload.model_name,
            "validation_status": attempt.validation_status,
            "auto_merge_allowed": False,
        },
    )
    db.commit()
    db.refresh(attempt)
    return RemediationResponse.model_validate(attempt)


@router.get("", response_model=PaginatedResponse[RemediationResponse])
def list_remediations(
    finding_id: Annotated[str | None, Query(max_length=36)] = None,
    validation_status: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> PaginatedResponse[RemediationResponse]:
    """List remediation attempts belonging strictly to the caller's organization."""
    filters = [RemediationAttempt.organization_id == auth.organization_id]
    if finding_id is not None:
        filters.append(RemediationAttempt.finding_id == finding_id)
    if validation_status is not None:
        filters.append(RemediationAttempt.validation_status == validation_status)

    total = db.execute(select(func.count(RemediationAttempt.id)).where(*filters)).scalar_one()
    rows = (
        db.execute(
            select(RemediationAttempt)
            .where(*filters)
            .order_by(RemediationAttempt.created_at.desc(), RemediationAttempt.id.asc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    items = [RemediationResponse.model_validate(row) for row in rows]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get("/{attempt_id}", response_model=RemediationResponse)
def get_remediation(
    attempt_id: str,
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> RemediationResponse:
    """Fetch a single remediation attempt scoped strictly to the caller's organization."""
    attempt = db.execute(
        select(RemediationAttempt).where(
            RemediationAttempt.id == attempt_id,
            RemediationAttempt.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if attempt is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remediation attempt not found.",
        )
    return RemediationResponse.model_validate(attempt)


@router.post("/{attempt_id}/review", response_model=RemediationResponse)
def review_remediation(
    attempt_id: str,
    payload: RemediationReviewRequest,
    auth: AuthContext = Depends(_REVIEW_ROLES),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> RemediationResponse:
    """Record an owner/admin human review decision (manual PR only — never auto-merges)."""
    attempt = db.execute(
        select(RemediationAttempt).where(
            RemediationAttempt.id == attempt_id,
            RemediationAttempt.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if attempt is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remediation attempt not found.",
        )

    attempt.validation_status = payload.decision.value
    attempt.reviewed_by_user_id = auth.user_id
    attempt.validation_report = {
        **attempt.validation_report,
        "review": {
            "decision": payload.decision.value,
            "reviewed_by_user_id": auth.user_id,
            "reviewed_at": datetime.now(UTC).isoformat(),
            "note": payload.note,
            "auto_merge_allowed": False,
        },
    }
    record_audit_event(
        db,
        auth,
        action="remediation.reviewed",
        resource_type="remediation_attempt",
        resource_id=attempt.id,
        metadata={
            "finding_id": attempt.finding_id,
            "decision": payload.decision.value,
            "auto_merge_allowed": False,
        },
    )
    db.commit()
    db.refresh(attempt)
    return RemediationResponse.model_validate(attempt)


@router.post(
    "/{attempt_id}/draft-pr-preview",
    response_model=RemediationDraftPrPreviewResponse,
)
def generate_draft_pr_preview(
    attempt_id: str,
    auth: AuthContext = Depends(_REVIEW_ROLES),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> RemediationDraftPrPreviewResponse:
    """Build a draft-only PR payload for manual submission (no GitHub write API calls)."""
    attempt = db.execute(
        select(RemediationAttempt).where(
            RemediationAttempt.id == attempt_id,
            RemediationAttempt.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if attempt is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remediation attempt not found.",
        )

    review_block = attempt.validation_report.get("review")
    review_decision = review_block.get("decision") if isinstance(review_block, dict) else None
    is_approved = (
        attempt.reviewed_by_user_id is not None
        and review_decision == RemediationReviewDecision.APPROVED_FOR_MANUAL_PR.value
    )
    if not is_approved:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Remediation must be approved by an owner or admin before draft PR preview.",
        )

    scanner_status = attempt.validation_report.get("validation_status")
    is_verified = (
        attempt.validation_status == "verified_resolved"
        or scanner_status == "verified_resolved"
    )
    if not is_verified:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Remediation must have validation_status='verified_resolved' for draft PR.",
        )

    finding = db.execute(
        select(SecurityFinding).where(
            SecurityFinding.id == attempt.finding_id,
            SecurityFinding.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )

    repo = db.execute(
        select(Repository).where(
            Repository.id == finding.repository_id,
            Repository.organization_id == auth.organization_id,
        )
    ).scalar_one_or_none()
    if repo is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found.",
        )

    branch_name = f"privward/fix-{finding.rule_id.lower()}-{attempt.id[:8]}"
    title = f"[PrivWard Draft] Fix {finding.rule_id}: {finding.title}"[:120]
    body = (
        "## PrivWard Draft Remediation Preview\n\n"
        f"- **Finding:** `{finding.rule_id}` (`{finding.sub_rule_id}`)\n"
        f"- **Location:** `{finding.file_path}:{finding.start_line}`\n"
        f"- **Remediation Attempt:** `{attempt.id}`\n"
        "- **Validation Status:** `verified_resolved`\n"
        "- **Auto-Merge:** Disabled (`human_review_required: true`)\n\n"
        "> **Disclaimer:** Engineering remediation draft only — not legal advice or DPDP "
        "compliance certification. Review the diff and tests before opening or merging a PR.\n"
    )

    record_audit_event(
        db,
        auth,
        action="remediation.draft_pr_preview_generated",
        resource_type="remediation_attempt",
        resource_id=attempt.id,
        metadata={
            "finding_id": finding.id,
            "branch_name": branch_name,
            "draft": True,
            "auto_merge_allowed": False,
            "external_api_called": False,
        },
    )
    db.commit()

    return RemediationDraftPrPreviewResponse(
        repository_full_name=repo.full_name,
        base_branch=repo.default_branch,
        branch_name=branch_name,
        title=title,
        body=body,
        diff=attempt.proposed_diff,
    )
