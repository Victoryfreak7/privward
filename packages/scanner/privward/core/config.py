"""Strict Pydantic v2 schema for repository-level ``.privward.yaml`` (PW006)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _StrictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EntityClassification(_StrictConfig):
    role: Literal["data_fiduciary", "data_processor", "mixed", "unknown"] = "unknown"
    third_schedule_category: Literal[
        "none",
        "ecommerce_2cr",
        "online_gaming_50l",
        "social_media_2cr",
        "unknown",
    ] = "unknown"
    significant_data_fiduciary: bool = False


class ApplicationConfig(_StrictConfig):
    name: str = Field(min_length=1)
    owner_team: str | None = None
    privacy_contact_email: str | None = None
    processes_personal_data: bool = True
    entity_classification: EntityClassification = Field(default_factory=EntityClassification)
    jurisdictions: tuple[str, ...] = ("IN",)


class StorageLocation(_StrictConfig):
    id: str = Field(min_length=1)
    type: str = Field(min_length=1)
    resource_ref: str | None = None
    region: str | None = None
    encrypted_at_rest: bool | None = None
    personal_data: bool = True


class RetentionPolicy(_StrictConfig):
    period_days: int = Field(ge=1)
    basis_note: str | None = None
    automated_cleanup: bool | None = None


class DeletionMechanism(_StrictConfig):
    type: Literal["api_endpoint", "admin_workflow", "manual_ticket", "none", "unknown"] = "unknown"
    reference: str | None = None
    cascades_to_processors: Literal["yes", "partial", "no", "unknown"] = "unknown"


class DataCategory(_StrictConfig):
    id: str = Field(min_length=1)
    description: str | None = None
    personal_data_types: tuple[str, ...] = ()
    sensitivity_hint: Literal[
        "standard", "high_impact", "child_data", "financial", "health", "unknown"
    ] = "standard"
    purpose: str | None = None
    lawful_basis_note: str | None = None
    components: tuple[str, ...] = ()
    storage_locations: tuple[StorageLocation, ...] = ()
    retention_policy: RetentionPolicy | None = None
    deletion_mechanism: DeletionMechanism | None = None
    business_owner: str | None = None


class ThirdPartyProcessor(_StrictConfig):
    name: str = Field(min_length=1)
    category: str = Field(min_length=1)
    sdk_packages: tuple[str, ...] = ()
    data_categories_shared: tuple[str, ...] = ()
    dpa_signed: Literal["yes", "no", "unknown"] = "unknown"
    region: str | None = None


class ScannerOverrides(_StrictConfig):
    analytics_sinks: tuple[str, ...] = ()
    allowlisted_non_pii_keys: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()


class PrivWardConfig(_StrictConfig):
    """Repository-level privacy inventory contract (``.privward.yaml``)."""

    schema_version: Literal["1.0"]
    application: ApplicationConfig
    data_categories: tuple[DataCategory, ...] = ()
    third_party_processors: tuple[ThirdPartyProcessor, ...] = ()
    scanner_overrides: ScannerOverrides = Field(default_factory=ScannerOverrides)
