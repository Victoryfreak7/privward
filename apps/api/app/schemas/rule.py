"""DPDP rule catalogue API response schemas."""

from __future__ import annotations

from datetime import date

from app.schemas.common import StrictSchema


class DpdpRuleResponse(StrictSchema):
    dpdp_rule_id: str
    rule_ids: list[str]
    sub_rule_prefixes: list[str]
    rule_name: str
    description: str
    technical_condition: str
    applicable_languages: list[str]
    severity: str
    confidence: str
    dpdp_act_section: str | None
    dpdp_rule: str | None
    official_gazette_reference: str
    official_url: str | None
    commencement_status: str
    effective_date: date | None
    applicability_status: str
    applicability_conditions: str
    legal_certainty_level: str
    remediation_guidance: str
    last_legal_review_date: date | None
    rule_version: str
    penalty_context_note: str | None


class DpdpCatalogueResponse(StrictSchema):
    schema_version: str
    catalogue_version: str
    last_updated: date
    total: int
    disclaimer: str = (
        "Engineering review references only — NOT legal advice or DPDP compliance certification."
    )
    entries: list[DpdpRuleResponse]
