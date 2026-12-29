"""Shared pagination, health, and error response schemas."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class StrictSchema(BaseModel):
    """Base schema rejecting unexpected input fields."""

    model_config = ConfigDict(extra="forbid")


class PaginatedResponse[T](StrictSchema):
    """Offset-paginated list response envelope."""

    items: list[T]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class HealthResponse(StrictSchema):
    status: str
    database: str
