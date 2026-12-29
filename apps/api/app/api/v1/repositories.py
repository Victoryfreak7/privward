"""Tenant-scoped repository endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.auth import AuthContext, Role, get_auth_context, require_role
from app.db.models import GitHubInstallation, Repository
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.repository import RepositoryCreateRequest, RepositoryResponse

router = APIRouter(prefix="/api/v1/repositories", tags=["repositories"])

_WRITE_ROLES = require_role(Role.OWNER, Role.ADMIN, Role.DEVELOPER)


@router.get("", response_model=PaginatedResponse[RepositoryResponse])
def list_repositories(
    active: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> PaginatedResponse[RepositoryResponse]:
    """List repositories belonging strictly to the caller's organization."""
    base_filter = [Repository.organization_id == auth.organization_id]
    if active is not None:
        base_filter.append(Repository.active.is_(active))

    total = db.execute(select(func.count(Repository.id)).where(*base_filter)).scalar_one()
    rows = (
        db.execute(
            select(Repository)
            .where(*base_filter)
            .order_by(Repository.created_at.desc(), Repository.id.asc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    items = [RepositoryResponse.model_validate(repo) for repo in rows]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.post("", response_model=RepositoryResponse, status_code=status.HTTP_201_CREATED)
def create_repository(
    payload: RepositoryCreateRequest,
    auth: AuthContext = Depends(_WRITE_ROLES),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> RepositoryResponse:
    """Register a repository inside the caller's organization."""
    if payload.github_installation_id is not None:
        installation = db.execute(
            select(GitHubInstallation).where(
                GitHubInstallation.id == payload.github_installation_id,
                GitHubInstallation.organization_id == auth.organization_id,
            )
        ).scalar_one_or_none()
        if installation is None:
            # Return 404 so cross-tenant installation UUIDs cannot be probed.
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="GitHub installation not found.",
            )

    repo = Repository(
        organization_id=auth.organization_id,
        github_installation_id=payload.github_installation_id,
        full_name=payload.full_name,
        default_branch=payload.default_branch,
        active=payload.active,
    )
    db.add(repo)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository already exists in this organization.",
        ) from exc

    record_audit_event(
        db,
        auth,
        action="repository.created",
        resource_type="repository",
        resource_id=repo.id,
        metadata={"full_name": repo.full_name, "default_branch": repo.default_branch},
    )
    db.commit()
    db.refresh(repo)
    return RepositoryResponse.model_validate(repo)
