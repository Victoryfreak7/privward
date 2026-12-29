"""DPDP engineering rule catalogue loader (read-only, ``yaml.safe_load`` only)."""

from __future__ import annotations

from datetime import date
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class CatalogueLoadError(RuntimeError):
    """Raised when the configured DPDP catalogue file is missing or invalid."""


class HistoricalRuleVersion(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_version: str
    effective_date: date | None = None
    summary: str


class DpdpRuleEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dpdp_rule_id: str
    rule_ids: tuple[str, ...] = ()
    sub_rule_prefixes: tuple[str, ...] = ()
    rule_name: str
    description: str
    technical_condition: str
    applicable_languages: tuple[str, ...] = ()
    severity: str
    confidence: str
    dpdp_act_section: str | None = None
    dpdp_rule: str | None = None
    official_gazette_reference: str
    official_url: str | None = None
    commencement_status: str
    effective_date: date | None = None
    applicability_status: str
    applicability_conditions: str
    legal_certainty_level: str
    remediation_guidance: str
    last_legal_review_date: date | None = None
    rule_version: str
    penalty_context_note: str | None = None
    historical_versions: tuple[HistoricalRuleVersion, ...] = ()

    @model_validator(mode="after")
    def _validate_url(self) -> DpdpRuleEntry:
        if self.official_url is not None and not self.official_url.startswith("https://"):
            raise ValueError("official_url must use https://")
        return self


class DpdpCatalogueDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str
    catalogue_version: str
    last_updated: date
    entries: tuple[DpdpRuleEntry, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> DpdpCatalogueDocument:
        seen: set[str] = set()
        for entry in self.entries:
            if entry.dpdp_rule_id in seen:
                raise ValueError(f"Duplicate dpdp_rule_id: {entry.dpdp_rule_id}")
            seen.add(entry.dpdp_rule_id)
        return self


def load_dpdp_catalogue(path: Path) -> DpdpCatalogueDocument:
    """Read and strictly validate a DPDP rule catalogue YAML file."""
    return _load_cached(str(path.resolve()))


@lru_cache(maxsize=4)
def _load_cached(resolved_path: str) -> DpdpCatalogueDocument:
    path = Path(resolved_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogueLoadError(f"DPDP catalogue not readable: {path.name}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise CatalogueLoadError("Invalid YAML in DPDP catalogue.") from exc

    if not isinstance(data, dict):
        raise CatalogueLoadError("DPDP catalogue root must be a YAML mapping.")

    try:
        return DpdpCatalogueDocument.model_validate(data)
    except Exception as exc:
        raise CatalogueLoadError("DPDP catalogue schema validation failed.") from exc
