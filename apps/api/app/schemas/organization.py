"""Organization response schema."""

from __future__ import annotations

from datetime import datetime

from pydantic import ConfigDict

from app.schemas.common import StrictSchema


class OrganizationResponse(StrictSchema):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: str
    name: str
    slug: str
    created_at: datetime
