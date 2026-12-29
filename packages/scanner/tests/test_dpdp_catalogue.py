"""Tests for the versioned DPDP rule catalogue and mapping logic."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from privward.findings.models import (
    ApplicabilityStatus,
    Category,
    CommencementStatus,
    Confidence,
    Evidence,
    Finding,
    Location,
    ScanMetadata,
    Severity,
    SourceEngine,
    compute_fingerprint,
    make_finding_id,
)
from privward.rules.catalogue import (
    CatalogueError,
    default_catalogue_path,
    enrich_findings,
    load_catalogue,
    mappings_for_finding,
)


def _dummy_finding(
    *,
    rule_id: str,
    sub_rule_id: str,
    category: Category = Category.PRIVACY,
    applicability: ApplicabilityStatus = ApplicabilityStatus.POTENTIALLY_APPLICABLE,
) -> Finding:
    fp = compute_fingerprint(
        rule_id=rule_id,
        sub_rule_id=sub_rule_id,
        file_path="app/main.py",
        symbol_context=None,
        line_text="sample",
    )
    return Finding(
        finding_id=make_finding_id(fp),
        fingerprint=fp,
        rule_id=rule_id,
        sub_rule_id=sub_rule_id,
        source_engine=SourceEngine.OPENGREP,
        engine_rule_id=sub_rule_id,
        title="Sample",
        category=category,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        location=Location(file_path="app/main.py", start_line=1, end_line=1),
        evidence=Evidence(snippet="sample"),
        explanation="sample",
        potential_impact="sample",
        suggested_remediation="sample",
        applicability_status=applicability,
        scan_metadata=ScanMetadata(
            scan_id="scan_cat_test",
            timestamp_utc=datetime(2026, 12, 29, tzinfo=UTC),
            scanner_version="0.1.0",
        ),
    )


def test_default_catalogue_loads_and_has_pending_review_honesty() -> None:
    cat = load_catalogue(default_catalogue_path())
    assert cat.catalogue_version == "2026.12.1"
    ids = {e.dpdp_rule_id for e in cat.entries}
    assert {"DPDP-S8-GEN", "DPDP-S8-4", "DPDP-R6-1A", "DPDP-R6-1B", "DPDP-R7", "DPDP-S12"}.issubset(
        ids
    )
    assert "SEC-GEN-SECRET" in ids
    for entry in cat.entries:
        if entry.commencement_status == CommencementStatus.ENACTED_NOT_YET_COMMENCED:
            assert entry.effective_date is not None
            assert entry.last_legal_review_date is None


def test_pw004_checkov_subrules_map_to_specific_rule_6_clauses() -> None:
    cat = load_catalogue()

    kms = _dummy_finding(
        rule_id="PW004", sub_rule_id="PW004-TF-CKV_AWS_145", category=Category.IAC_SECURITY
    )
    iam = _dummy_finding(
        rule_id="PW004", sub_rule_id="PW004-TF-CKV_AWS_62", category=Category.IAC_SECURITY
    )
    log = _dummy_finding(
        rule_id="PW004", sub_rule_id="PW004-TF-CKV_AWS_18", category=Category.IAC_SECURITY
    )
    ver = _dummy_finding(
        rule_id="PW004", sub_rule_id="PW004-TF-CKV_AWS_21", category=Category.IAC_SECURITY
    )
    other = _dummy_finding(
        rule_id="PW004", sub_rule_id="PW004-TF-CKV2_AWS_61", category=Category.IAC_SECURITY
    )

    assert [m.dpdp_rule_id for m in mappings_for_finding(kms, cat)] == ["DPDP-R6-1A"]
    assert [m.dpdp_rule_id for m in mappings_for_finding(iam, cat)] == ["DPDP-R6-1B"]
    assert [m.dpdp_rule_id for m in mappings_for_finding(log, cat)] == ["DPDP-R6-1C"]
    assert [m.dpdp_rule_id for m in mappings_for_finding(ver, cat)] == ["DPDP-R6-1D"]
    assert [m.dpdp_rule_id for m in mappings_for_finding(other, cat)] == ["DPDP-S8-4"]


def test_pw005_stays_not_dpdp_specific_after_enrichment() -> None:
    cat = load_catalogue()
    secret = _dummy_finding(
        rule_id="PW005",
        sub_rule_id="PW005-SECRET-GITHUB-PAT",
        category=Category.SECURITY,
        applicability=ApplicabilityStatus.NOT_DPDP_SPECIFIC,
    )
    enriched = enrich_findings((secret,), cat)[0]
    assert enriched.applicability_status == ApplicabilityStatus.NOT_DPDP_SPECIFIC
    assert [m.dpdp_rule_id for m in enriched.legal_mappings] == ["SEC-GEN-SECRET"]
    assert enriched.scan_metadata.catalogue_version == cat.catalogue_version


def test_rejects_invalid_or_missing_catalogue(tmp_path: Path) -> None:
    with pytest.raises(CatalogueError, match="not readable"):
        load_catalogue(tmp_path / "missing.yaml")

    bad_url = tmp_path / "bad.yaml"
    bad_url.write_text(
        """
schema_version: "1.0"
catalogue_version: "test"
last_updated: "2026-12-29"
entries:
  - dpdp_rule_id: "BAD"
    rule_name: "Bad"
    description: "Bad"
    technical_condition: "Bad"
    severity: "low"
    confidence: "low"
    official_gazette_reference: "Ref"
    official_url: "http://insecure.example.com"
    commencement_status: "enacted_not_yet_commenced"
    effective_date: "2027-05-13"
    applicability_status: "potentially_applicable"
    applicability_conditions: "Test"
    legal_certainty_level: "requires_legal_interpretation"
    remediation_guidance: "Fix"
    rule_version: "1.0.0"
""",
        encoding="utf-8",
    )
    with pytest.raises(CatalogueError, match="schema validation"):
        load_catalogue(bad_url)
