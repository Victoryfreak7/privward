"""Strict loader and mapper for the versioned DPDP engineering rule catalogue.

Keeps statutory interpretations strictly outside detector YAML and Python logic
(see ``docs/RULE_CATALOGUE.md``). Uses ``yaml.safe_load`` only (Threat Model T01).
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from privward.findings.models import (
    ApplicabilityStatus,
    CommencementStatus,
    Confidence,
    Finding,
    LegalCertainty,
    LegalMapping,
    Severity,
)


class CatalogueError(ValueError):
    """Raised when the DPDP rule catalogue file is missing or invalid."""


class HistoricalRuleVersion(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_version: str
    effective_date: date | None = None
    summary: str


class DpdpRuleEntry(BaseModel):
    """Single versioned engineering rule entry inside ``catalogue.yaml``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dpdp_rule_id: str
    rule_ids: tuple[str, ...] = ()
    sub_rule_prefixes: tuple[str, ...] = ()
    rule_name: str
    description: str
    technical_condition: str
    applicable_languages: tuple[str, ...] = ()
    severity: Severity
    confidence: Confidence
    dpdp_act_section: str | None = None
    dpdp_rule: str | None = None
    official_gazette_reference: str
    official_url: str | None = None
    commencement_status: CommencementStatus
    effective_date: date | None = None
    applicability_status: ApplicabilityStatus
    applicability_conditions: str
    legal_certainty_level: LegalCertainty
    remediation_guidance: str
    last_legal_review_date: date | None = None
    rule_version: str
    penalty_context_note: str | None = None
    historical_versions: tuple[HistoricalRuleVersion, ...] = ()

    @model_validator(mode="after")
    def _validate_url_scheme(self) -> DpdpRuleEntry:
        if self.official_url is not None and not self.official_url.startswith("https://"):
            raise ValueError(f"official_url must use https://, got {self.official_url!r}")
        if (
            self.commencement_status == CommencementStatus.ENACTED_NOT_YET_COMMENCED
            and self.effective_date is None
        ):
            raise ValueError(
                f"{self.dpdp_rule_id}: enacted_not_yet_commenced requires effective_date"
            )
        return self

    def to_legal_mapping(self, catalogue_version: str) -> LegalMapping:
        """Convert this catalogue entry into an immutable finding LegalMapping."""
        return LegalMapping(
            dpdp_rule_id=self.dpdp_rule_id,
            catalogue_version=catalogue_version,
            act_section=self.dpdp_act_section,
            dpdp_rule=self.dpdp_rule,
            official_reference=self.official_gazette_reference,
            official_url=self.official_url,
            effective_date=self.effective_date,
            commencement_status=self.commencement_status,
            legal_certainty=self.legal_certainty_level,
            applicability_status=self.applicability_status,
            relevance_note=self.description.strip(),
        )


class DpdpCatalogue(BaseModel):
    """Top-level validated DPDP rule catalogue document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str
    catalogue_version: str
    last_updated: date
    entries: tuple[DpdpRuleEntry, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> DpdpCatalogue:
        seen: set[str] = set()
        for entry in self.entries:
            if entry.dpdp_rule_id in seen:
                raise ValueError(f"Duplicate dpdp_rule_id: {entry.dpdp_rule_id}")
            seen.add(entry.dpdp_rule_id)
        return self


def default_catalogue_path() -> Path:
    """Locate default ``rules/dpdp/v2026.12/catalogue.yaml`` relative to checkout."""
    repo_candidate = Path(__file__).resolve().parents[4] / "rules" / "dpdp" / "v2026.12"
    candidate = repo_candidate / "catalogue.yaml"
    if candidate.is_file():
        return candidate
    return Path.cwd() / "rules" / "dpdp" / "v2026.12" / "catalogue.yaml"


def load_catalogue(catalogue_path: Path | None = None) -> DpdpCatalogue:
    """Parse and strictly validate a DPDP engineering catalogue YAML file."""
    path = catalogue_path or default_catalogue_path()
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogueError(f"DPDP catalogue not readable: {path}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise CatalogueError(f"Invalid YAML in DPDP catalogue {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise CatalogueError(f"DPDP catalogue root must be a YAML mapping: {path}")

    try:
        return DpdpCatalogue.model_validate(data)
    except Exception as exc:
        raise CatalogueError(f"DPDP catalogue schema validation failed: {exc}") from exc


def mappings_for_finding(finding: Finding, catalogue: DpdpCatalogue) -> tuple[LegalMapping, ...]:
    """Match a normalized finding to applicable catalogue entries deterministically.

    Prefers specific ``sub_rule_prefixes`` matches (used for PW004 Checkov checks
    and PW006 sub-checks) before falling back to broad ``rule_ids`` matches.
    """
    eligible = [entry for entry in catalogue.entries if finding.rule_id in entry.rule_ids]
    if not eligible:
        return ()

    specific = [
        entry
        for entry in eligible
        if entry.sub_rule_prefixes
        and any(
            finding.sub_rule_id == prefix or finding.sub_rule_id.startswith(f"{prefix}-")
            for prefix in entry.sub_rule_prefixes
        )
    ]
    if specific:
        selected = specific
    else:
        # Use entries that do not restrict strictly to unrelated sub-rule prefixes.
        general = [entry for entry in eligible if not entry.sub_rule_prefixes]
        selected = general if general else eligible

    return tuple(entry.to_legal_mapping(catalogue.catalogue_version) for entry in selected)


def enrich_findings(
    findings: tuple[Finding, ...],
    catalogue: DpdpCatalogue,
) -> tuple[Finding, ...]:
    """Return immutable copies of ``findings`` enriched with DPDP catalogue mappings."""
    enriched: list[Finding] = []
    for finding in findings:
        mapped = mappings_for_finding(finding, catalogue)
        updated_meta = finding.scan_metadata.model_copy(
            update={"catalogue_version": catalogue.catalogue_version}
        )
        update_fields: dict[str, object] = {
            "legal_mappings": mapped,
            "scan_metadata": updated_meta,
        }
        # Never overwrite explicit detector classifications such as
        # PW005 not_dpdp_specific or PW006-06 needs_manual_review.
        if (
            finding.applicability_status
            not in (
                ApplicabilityStatus.NOT_DPDP_SPECIFIC,
                ApplicabilityStatus.NEEDS_MANUAL_REVIEW,
            )
            and len(mapped) == 1
        ):
            update_fields["applicability_status"] = mapped[0].applicability_status
        enriched.append(finding.model_copy(update=update_fields))
    return tuple(enriched)
