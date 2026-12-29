"""End-to-end tests for orchestrator and live ``privward scan`` CLI command."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privward.cli.main import app
from privward.core.orchestrator import exceeds_threshold, run_scan
from privward.findings.models import Severity

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "fixtures"
ALL_ENGINES_AVAILABLE = all(
    shutil.which(bin_name) is not None for bin_name in ("opengrep", "checkov", "gitleaks")
)
runner = CliRunner()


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
    assert payload["files_scanned"] >= 1
    assert payload["summary_by_rule"]["PW001"] == 4
    assert payload["summary_by_rule"]["PW003"] == 2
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
    # Build a combined mini-repo containing code (PW001), Terraform (PW004), and secret (PW005).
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
    assert {"PW001", "PW004", "PW005"}.issubset(rules_found)
    assert token not in report.model_dump_json()
    assert exceeds_threshold(report.findings, Severity.CRITICAL) is True
