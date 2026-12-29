"""Tests for SARIF 2.1.0 and Markdown reporters plus CLI format flags."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privward.cli.main import app
from privward.core.orchestrator import EngineSummary, ScanReport, SkippedSummary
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
from privward.reporting.markdown_reporter import render_markdown
from privward.reporting.sarif_reporter import build_sarif_dict, render_sarif

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "fixtures"
ALL_ENGINES_AVAILABLE = all(
    shutil.which(bin_name) is not None for bin_name in ("opengrep", "checkov", "gitleaks")
)
runner = CliRunner()


def _sample_report(count: int = 1) -> ScanReport:
    findings: list[Finding] = []
    for idx in range(count):
        fp = compute_fingerprint(
            rule_id="PW001",
            sub_rule_id="PW001-PY-LOG-TAINT",
            file_path="app/auth.py",
            symbol_context=f"fn_{idx}",
            line_text=f"logger.info(user.email) #{idx}",
        )
        findings.append(
            Finding(
                finding_id=make_finding_id(fp),
                fingerprint=fp,
                rule_id="PW001",
                sub_rule_id="PW001-PY-LOG-TAINT",
                source_engine=SourceEngine.OPENGREP,
                engine_rule_id="privward.python.pw001.log-pii-taint",
                title="Potential personal data field passed to application logger",
                category=Category.PRIVACY,
                severity=Severity.HIGH if idx == 0 else Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                location=Location(
                    file_path="app/auth.py",
                    start_line=idx + 1,
                    end_line=idx + 1,
                    start_column=5,
                    end_column=28,
                ),
                evidence=Evidence(
                    snippet=f"logger.info(user.email) #{idx}",
                    redacted=True,
                    redaction_reason="test",
                ),
                explanation="Field named email passed to logger.",
                potential_impact="Wider exposure in logs.",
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
                        relevance_note="Illustrative masking safeguard.",
                    ),
                ),
                applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
                scan_metadata=ScanMetadata(
                    scan_id="scan_rep_001",
                    timestamp_utc=datetime(2026, 12, 29, 10, 0, tzinfo=UTC),
                    scanner_version="0.1.0",
                    catalogue_version="2026.12.1",
                ),
            )
        )
    return ScanReport(
        scan_id="scan_rep_001",
        target_root="/workspace/demo",
        timestamp_utc=datetime(2026, 12, 29, 10, 0, tzinfo=UTC),
        scanner_version="0.1.0",
        catalogue_version="2026.12.1",
        duration_ms=42,
        files_scanned=3,
        privacy_config_found=True,
        skipped=SkippedSummary(),
        engines=(EngineSummary(engine="opengrep", version="2.2.0", findings_count=count),),
        summary_by_severity={"high": 1} if count == 1 else {"high": 1, "medium": count - 1},
        summary_by_rule={"PW001": count},
        findings=tuple(findings),
    )


def test_sarif_210_structure_and_truncation() -> None:
    report = _sample_report(count=3)
    sarif_str = render_sarif(report)
    sarif = json.loads(sarif_str)

    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "PrivWard"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 3

    first = run["results"][0]
    assert first["level"] == "error"
    assert first["ruleId"] == "PW001-PY-LOG-TAINT"
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/auth.py"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert first["partialFingerprints"]["privwardFingerprint"].startswith("sha256:")
    assert first["properties"]["dpdpRuleIds"] == ["DPDP-R6-1A"]

    capped = build_sarif_dict(report, max_results=2)
    assert len(capped["runs"][0]["results"]) == 2
    assert capped["runs"][0]["properties"]["truncated"] is True
    assert capped["runs"][0]["properties"]["totalActiveFindings"] == 3


def test_markdown_reporter_includes_evidence_dpdp_and_disclaimer() -> None:
    md = render_markdown(_sample_report(count=1))
    assert "# PrivWard Scan Report" in md
    assert "not legal advice" in md
    assert "DPDP-R6-1A" in md
    assert "2027-05-13" in md
    assert "app/auth.py:1" in md
    assert "logger.info(user.email) #0" in md


@pytest.mark.skipif(not ALL_ENGINES_AVAILABLE, reason="One or more scanner engines missing")
def test_cli_outputs_sarif_and_markdown_files(tmp_path: Path) -> None:
    sarif_path = tmp_path / "out.sarif"
    md_path = tmp_path / "out.md"

    res_sarif = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_DIR / "vulnerable-nextjs"),
            "--format",
            "sarif",
            "--output",
            str(sarif_path),
        ],
    )
    assert res_sarif.exit_code == 0
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 7

    res_md = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_DIR / "vulnerable-nextjs"),
            "--format",
            "markdown",
            "--output",
            str(md_path),
        ],
    )
    assert res_md.exit_code == 0
    md = md_path.read_text(encoding="utf-8")
    assert "# PrivWard Scan Report" in md
    assert "DPDP-R6-1A" in md
