"""Organization endpoint (strictly scoped to caller's own organization)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import AuthContext, get_auth_context
from app.db.models import Organization
from app.db.session import get_db
from app.schemas.organization import OrganizationResponse

router = APIRouter(prefix="/api/v1/organizations", tags=["organizations"])


@router.get("", response_model=list[OrganizationResponse])
def list_organizations(
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> list[OrganizationResponse]:
    """Return only the authenticated caller's organization."""
    org = db.execute(
        select(Organization).where(Organization.id == auth.organization_id)
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    return [OrganizationResponse.model_validate(org)]
