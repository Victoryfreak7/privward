"""GitHub App integration and webhook schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import StrictSchema


class GitHubInstallationStatusResponse(StrictSchema):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: str
    organization_id: str
    installation_id: int
    permissions_snapshot: dict[str, Any]
    created_at: datetime


class GitHubStatusListResponse(StrictSchema):
    permission_mode: str = "read_only_default"
    items: list[GitHubInstallationStatusResponse]


class GitHubWebhookResponse(StrictSchema):
    status: str
    event: str
    action: str | None = None
    installation_id: int | None = None


class WebhookAccountPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    login: str | None = Field(default=None, max_length=120)


class WebhookInstallationPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int = Field(ge=1)
    account: WebhookAccountPayload | None = None
    permissions: dict[str, str] = Field(default_factory=dict)


class WebhookRepoItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    full_name: str = Field(min_length=3, max_length=255)


class GitHubInstallationEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    action: str = Field(min_length=1, max_length=64)
    installation: WebhookInstallationPayload


class GitHubInstallationRepositoriesEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    action: str = Field(min_length=1, max_length=64)
    installation: WebhookInstallationPayload
    repositories_added: list[WebhookRepoItem] = Field(default_factory=list)
    repositories_removed: list[WebhookRepoItem] = Field(default_factory=list)
