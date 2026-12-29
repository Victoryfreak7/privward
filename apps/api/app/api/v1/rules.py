"""Read-only public DPDP engineering rule catalogue endpoint."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.core.catalogue import CatalogueLoadError, load_dpdp_catalogue
from app.core.config import Settings
from app.schemas.rule import DpdpCatalogueResponse, DpdpRuleResponse

router = APIRouter(prefix="/api/v1/rules", tags=["rules"])


@router.get("", response_model=DpdpCatalogueResponse)
def list_rules(
    request: Request,
    rule_id: str | None = Query(default=None, pattern=r"^PW\d{3}$"),
    commencement_status: str | None = Query(default=None, max_length=64),
) -> DpdpCatalogueResponse:
    """Return the versioned read-only DPDP engineering rule catalogue."""
    settings: Settings = request.app.state.settings
    try:
        catalogue = load_dpdp_catalogue(settings.catalogue_path)
    except CatalogueLoadError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rule catalogue unavailable.",
        ) from exc

    entries = list(catalogue.entries)
    if rule_id is not None:
        entries = [entry for entry in entries if rule_id in entry.rule_ids]
    if commencement_status is not None:
        entries = [
            entry for entry in entries if entry.commencement_status == commencement_status
        ]

    return DpdpCatalogueResponse(
        schema_version=catalogue.schema_version,
        catalogue_version=catalogue.catalogue_version,
        last_updated=catalogue.last_updated,
        total=len(entries),
        entries=[
            DpdpRuleResponse(
                dpdp_rule_id=entry.dpdp_rule_id,
                rule_ids=list(entry.rule_ids),
                sub_rule_prefixes=list(entry.sub_rule_prefixes),
                rule_name=entry.rule_name,
                description=entry.description.strip(),
                technical_condition=entry.technical_condition.strip(),
                applicable_languages=list(entry.applicable_languages),
                severity=entry.severity,
                confidence=entry.confidence,
                dpdp_act_section=entry.dpdp_act_section,
                dpdp_rule=entry.dpdp_rule,
                official_gazette_reference=entry.official_gazette_reference,
                official_url=entry.official_url,
                commencement_status=entry.commencement_status,
                effective_date=entry.effective_date,
                applicability_status=entry.applicability_status,
                applicability_conditions=entry.applicability_conditions.strip(),
                legal_certainty_level=entry.legal_certainty_level,
                remediation_guidance=entry.remediation_guidance.strip(),
                last_legal_review_date=entry.last_legal_review_date,
                rule_version=entry.rule_version,
                penalty_context_note=entry.penalty_context_note,
            )
            for entry in entries
        ],
    )
