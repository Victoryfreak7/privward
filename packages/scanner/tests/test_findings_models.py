"""Tests for normalized Finding Pydantic schema and fingerprinting."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest
from pydantic import ValidationError

from privward.findings.models import (
    ApplicabilityStatus,
    Category,
    CommencementStatus,
    Confidence,
    Evidence,
    Finding,
    LegalCertainty,
    LegalMapping,
    Location,
    ScanMetadata,
    Severity,
    SourceEngine,
    compute_fingerprint,
    make_finding_id,
)


def _sample_finding() -> Finding:
    fp = compute_fingerprint(
        rule_id="PW001",
        sub_rule_id="PW001-PY-LOG-PII",
        file_path="apps/api/auth.py",
        symbol_context="register_user",
        line_text='logger.info("email=%s", user.email)',
    )
    return Finding(
        finding_id=make_finding_id(fp),
        fingerprint=fp,
        rule_id="PW001",
        sub_rule_id="PW001-PY-LOG-PII",
        source_engine=SourceEngine.OPENGREP,
        engine_rule_id="privward.python.logging.pii-field-exposure",
        title="Potential personal data field passed to application logger",
        category=Category.PRIVACY,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        location=Location(
            file_path="apps/api/auth.py",
            start_line=42,
            end_line=42,
            start_column=5,
            end_column=40,
            symbol_context="register_user",
        ),
        evidence=Evidence(
            snippet='logger.info("email=%s", user.email)',
            data_types_suspected=("email",),
            sink_type="application_log",
        ),
        explanation="Field named email passed to logger.",
        potential_impact="Increases exposure risk in log sinks.",
        suggested_remediation="Log user.id or mask before logging.",
        legal_mappings=(
            LegalMapping(
                dpdp_rule_id="DPDP-R6-1A",
                catalogue_version="2026.12.1",
                act_section="Section 8(5)",
                dpdp_rule="Rule 6(1)(a)",
                official_reference="G.S.R. 846(E), Rule 6(1)(a)",
                official_url="https://www.meity.gov.in/data-protection-framework",
                effective_date=date(2027, 5, 13),
                commencement_status=CommencementStatus.ENACTED_NOT_YET_COMMENCED,
                legal_certainty=LegalCertainty.REQUIRES_LEGAL_INTERPRETATION,
                applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
                relevance_note="Illustrative masking/tokenization safeguard.",
            ),
        ),
        applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
        scan_metadata=ScanMetadata(
            scan_id="scan_test_001",
            timestamp_utc=datetime(2026, 12, 29, 9, 30, tzinfo=UTC),
            scanner_version="0.1.0",
            catalogue_version="2026.12.1",
        ),
    )


def test_finding_round_trips_json_cleanly() -> None:
    finding = _sample_finding()
    raw_json = finding.model_dump_json()
    parsed = Finding.model_validate_json(raw_json)
    assert parsed == finding
    assert parsed.finding_id.startswith("pw_f_")
    assert parsed.fingerprint.startswith("sha256:")


def test_fingerprint_is_deterministic_and_whitespace_normalized() -> None:
    fp1 = compute_fingerprint(
        rule_id="PW001",
        sub_rule_id="PW001-PY-LOG-PII",
        file_path="src\\auth.py",
        symbol_context="login",
        line_text="  logger.info( user.email )\n",
    )
    fp2 = compute_fingerprint(
        rule_id="PW001",
        sub_rule_id="PW001-PY-LOG-PII",
        file_path="src/auth.py",
        symbol_context="login",
        line_text="logger.info( user.email )",
    )
    assert fp1 == fp2


def test_rejects_path_traversal_and_invalid_ranges() -> None:
    with pytest.raises(ValidationError):
        Location(file_path="../etc/passwd", start_line=1, end_line=1)

    with pytest.raises(ValidationError):
        Location(file_path="/abs/path.py", start_line=1, end_line=1)

    with pytest.raises(ValidationError):
        Location(file_path="app.py", start_line=10, end_line=5)

    with pytest.raises(ValidationError):
        Location(file_path="app.py", start_line=3, end_line=3, start_column=10, end_column=4)


def test_forbids_unknown_fields_and_bad_rule_id() -> None:
    data = _sample_finding().model_dump()
    data["unexpected_extra"] = "nope"
    with pytest.raises(ValidationError):
        Finding.model_validate(data)

    bad_rule = _sample_finding().model_dump()
    bad_rule["rule_id"] = "PG001"
    with pytest.raises(ValidationError):
        Finding.model_validate(bad_rule)
