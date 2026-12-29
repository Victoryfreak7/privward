"""Repository request and response schemas."""

from __future__ import annotations

import re
from datetime import datetime

from pydantic import ConfigDict, Field, field_validator

from app.schemas.common import StrictSchema

_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,120}$")


class RepositoryCreateRequest(StrictSchema):
    full_name: str = Field(min_length=3, max_length=255)
    default_branch: str = Field(default="main", min_length=1, max_length=120)
    github_installation_id: str | None = Field(default=None, max_length=36)
    active: bool = True

    @field_validator("full_name")
    @classmethod
    def _validate_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _REPO_NAME_RE.match(cleaned) or ".." in cleaned:
            raise ValueError("full_name must match 'owner/repo' without path traversal.")
        return cleaned

    @field_validator("default_branch")
    @classmethod
    def _validate_branch(cls, value: str) -> str:
        cleaned = value.strip()
        if not _BRANCH_RE.match(cleaned) or ".." in cleaned or cleaned.startswith("/"):
            raise ValueError("Invalid default_branch name.")
        return cleaned


class RepositoryResponse(StrictSchema):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: str
    organization_id: str
    github_installation_id: str | None
    full_name: str
    default_branch: str
    active: bool
    created_at: datetime
