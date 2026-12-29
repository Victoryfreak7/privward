"""End-to-end tests for orchestrator, DPDP enrichment, and live CLI commands."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privward.cli.main import app
from privward.core.orchestrator import exceeds_threshold, run_scan
from privward.findings.models import ApplicabilityStatus, Severity

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "fixtures"
ALL_ENGINES_AVAILABLE = all(
    shutil.which(bin_name) is not None for bin_name in ("opengrep", "checkov", "gitleaks")
)
runner = CliRunner()


def test_cli_rules_list_terminal_and_json() -> None:
    res_term = runner.invoke(app, ["rules", "list"])
    assert res_term.exit_code == 0
    assert "DPDP-R6-1A" in res_term.stdout
    assert "2027-05-13" in res_term.stdout

    res_json = runner.invoke(app, ["rules", "list", "--format", "json"])
    assert res_json.exit_code == 0
    data = json.loads(res_json.stdout)
    assert data["catalogue_version"] == "2026.12.1"
    assert len(data["entries"]) >= 12


@pytest.mark.skipif(not ALL_ENGINES_AVAILABLE, reason="One or more scanner engines missing")
def test_cli_scan_json_and_fail_on_vulnerable_python(tmp_path: Path) -> None:
    out_file = tmp_path / "report.json"
    res = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_DIR / "vulnerable-python"),
            "--format",
            "json",
            "--output",
            str(out_file),
            "--fail-on",
            "medium",
        ],
    )
    assert res.exit_code == 1
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["catalogue_version"] == "2026.12.1"
    assert payload["files_scanned"] >= 1
    assert payload["summary_by_rule"]["PW001"] == 4
    assert payload["summary_by_rule"]["PW003"] == 2
    assert payload["summary_by_rule"]["PW006"] == 1  # Missing .privward.yaml advisory (INFO)
    assert all(len(f["legal_mappings"]) >= 1 for f in payload["findings"])
    assert "not legal advice" in payload["disclaimer"]


@pytest.mark.skipif(not ALL_ENGINES_AVAILABLE, reason="One or more scanner engines missing")
def test_cli_scan_secure_python_exits_zero_with_terminal_output() -> None:
    res = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES_DIR / "secure-python"),
            "--fail-on",
            "low",
        ],
    )
    assert res.exit_code == 0
    assert "PrivWard Scan Summary" in res.stdout
    assert "No findings detected" in res.stdout


@pytest.mark.skipif(not ALL_ENGINES_AVAILABLE, reason="One or more scanner engines missing")
def test_orchestrator_end_to_end_combined_repo(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        "import logging\nlogger = logging.getLogger(__name__)\n"
        "def f(user):\n    logger.info(user.email)\n",
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "data" {\n  bucket = "mini-repo-insecure"\n}\n',
        encoding="utf-8",
    )
    token = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    (tmp_path / "cfg.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")

    report = run_scan(tmp_path)
    rules_found = set(report.summary_by_rule.keys())
    assert {"PW001", "PW004", "PW005", "PW006"}.issubset(rules_found)
    assert report.catalogue_version == "2026.12.1"
    assert token not in report.model_dump_json()

    pw005 = [f for f in report.findings if f.rule_id == "PW005"]
    assert all(f.applicability_status == ApplicabilityStatus.NOT_DPDP_SPECIFIC for f in pw005)
    assert exceeds_threshold(report.findings, Severity.CRITICAL) is True
