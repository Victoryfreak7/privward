"""Unit, security, and end-to-end rescan tests for PatchValidator (Phase 4.2)."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privward.cli.main import app
from privward.core.orchestrator import run_scan
from privward.findings.models import (
    ApplicabilityStatus,
    Category,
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
from privward.validation.patch_validator import (
    UnsafePatchError,
    ValidationStatus,
    validate_and_parse_diff,
    validate_patch,
)

HAS_OPENGREP = shutil.which("opengrep") is not None
ALL_ENGINES = all(
    shutil.which(bin_name) is not None for bin_name in ("opengrep", "checkov", "gitleaks")
)
runner = CliRunner()


def _make_pw001_repo(tmp_path: Path) -> tuple[Path, Finding]:
    app_dir = tmp_path / "app"
    app_dir.mkdir(parents=True)
    src = (
        "import logging\n"
        "logger = logging.getLogger(__name__)\n"
        "def signup(user):\n"
        '    logger.info("signup email=%s", user.email)\n'
    )
    (app_dir / "auth.py").write_text(src, encoding="utf-8")
    fp = compute_fingerprint(
        rule_id="PW001",
        sub_rule_id="PW001-PY-LOG-TAINT",
        file_path="app/auth.py",
        symbol_context=None,
        line_text='logger.info("signup email=%s", user.email)',
    )
    finding = Finding(
        finding_id=make_finding_id(fp),
        fingerprint=fp,
        rule_id="PW001",
        sub_rule_id="PW001-PY-LOG-TAINT",
        source_engine=SourceEngine.OPENGREP,
        engine_rule_id="privward.python.pw001.log-pii-taint",
        title="Potential personal data field passed to application logger",
        category=Category.PRIVACY,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        location=Location(file_path="app/auth.py", start_line=4, end_line=4),
        evidence=Evidence(snippet='logger.info("signup email=%s", user.email)'),
        explanation="Email passed to logger.",
        potential_impact="Exposure in logs.",
        suggested_remediation="Log user.id instead.",
        applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
        scan_metadata=ScanMetadata(
            scan_id="scan_val",
            timestamp_utc=datetime(2026, 12, 29, tzinfo=UTC),
            scanner_version="0.1.0",
        ),
    )
    return tmp_path, finding


@pytest.mark.parametrize(
    "bad_diff",
    [
        "--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/app/other.py\n+++ b/app/other.py\n@@ -1 +1 @@\n-a\n+b\n",
        "GIT binary patch\nliteral 1\n",
        "--- a/app/auth.py\n+++ b/app/auth.py\nnew file mode 100644\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/app/auth.py\n+++ b/app/auth.py\n@@ -1 +1 @@\n-a\n+b\n"
        "--- a/app/auth.py\n+++ b/app/auth.py\n@@ -1 +1 @@\n-a\n+b\n",
    ],
)
def test_unsafe_diffs_are_rejected(bad_diff: str) -> None:
    with pytest.raises(UnsafePatchError):
        validate_and_parse_diff(bad_diff, allowed_file_path="app/auth.py")


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_valid_fix_is_verified_resolved_without_mutating_original(tmp_path: Path) -> None:
    repo, finding = _make_pw001_repo(tmp_path)
    original_before = (repo / "app" / "auth.py").read_text(encoding="utf-8")

    good_diff = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -2,3 +2,3 @@\n"
        " logger = logging.getLogger(__name__)\n"
        " def signup(user):\n"
        '-    logger.info("signup email=%s", user.email)\n'
        '+    logger.info("signup user_id=%s", user.id)\n'
    )
    res = validate_patch(repo_root=repo, finding=finding, diff_text=good_diff)

    assert res.status == ValidationStatus.VERIFIED_RESOLVED
    assert res.before_findings_count == 1
    assert res.after_findings_count == 0
    assert res.syntax_check_status == "passed"
    assert res.tests_status == "skipped_none_configured"
    assert res.target_resolved is True
    assert res.new_regressions == ()
    assert (repo / "app" / "auth.py").read_text(encoding="utf-8") == original_before


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_regression_and_syntax_error_and_still_present_are_caught(tmp_path: Path) -> None:
    repo, finding = _make_pw001_repo(tmp_path)

    regression_diff = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -2,3 +2,4 @@\n"
        " logger = logging.getLogger(__name__)\n"
        " def signup(user):\n"
        '-    logger.info("signup email=%s", user.email)\n'
        '+    logger.info("signup user_id=%s", user.id)\n'
        '+    logger.error("backup phone=%s", user.phone)\n'
    )
    reg = validate_patch(repo_root=repo, finding=finding, diff_text=regression_diff)
    assert reg.status == ValidationStatus.REGRESSION_DETECTED
    assert len(reg.new_regressions) == 1

    syntax_diff = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -3,2 +3,2 @@\n"
        " def signup(user):\n"
        '-    logger.info("signup email=%s", user.email)\n'
        "+    logger.info(((\n"
    )
    syn = validate_patch(repo_root=repo, finding=finding, diff_text=syntax_diff)
    assert syn.status == ValidationStatus.SYNTAX_ERROR

    noop_comment_diff = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -3,2 +3,2 @@\n"
        " def signup(user):\n"
        '-    logger.info("signup email=%s", user.email)\n'
        '+    logger.info("signup email=%s", user.email)  # ok?\n'
    )
    still = validate_patch(repo_root=repo, finding=finding, diff_text=noop_comment_diff)
    assert still.status == ValidationStatus.STILL_PRESENT

    mismatch_diff = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-this line does not exist\n"
        "+replacement\n"
    )
    mismatch = validate_patch(repo_root=repo, finding=finding, diff_text=mismatch_diff)
    assert mismatch.status == ValidationStatus.PATCH_APPLY_FAILED


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_test_command_runs_with_scrubbed_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, finding = _make_pw001_repo(tmp_path)
    monkeypatch.setenv("PRIVWARD_SECRET_SHOULD_NOT_LEAK", "top_secret_val")

    good_diff = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -3,2 +3,2 @@\n"
        " def signup(user):\n"
        '-    logger.info("signup email=%s", user.email)\n'
        '+    logger.info("signup user_id=%s", user.id)\n'
    )
    res = validate_patch(
        repo_root=repo,
        finding=finding,
        diff_text=good_diff,
        test_command=(
            sys.executable,
            "-c",
            "import os; assert 'PRIVWARD_SECRET_SHOULD_NOT_LEAK' not in os.environ",
        ),
    )
    assert res.status == ValidationStatus.VERIFIED_RESOLVED
    assert res.tests_status == "passed"


@pytest.mark.skipif(not ALL_ENGINES, reason="One or more scanner engines missing")
def test_cli_remediate_offline_patch_file_and_dry_run(tmp_path: Path) -> None:
    repo, _ = _make_pw001_repo(tmp_path / "demo_repo")
    report = run_scan(repo)
    report_path = tmp_path / "report.json"
    report_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    pw001 = next(f for f in report.findings if f.rule_id == "PW001")

    # Dry-run never calls any external LLM.
    dry = runner.invoke(
        app, ["remediate", str(report_path), pw001.finding_id, "--repo", str(repo)]
    )
    assert dry.exit_code == 0
    assert "Dry-run only" in dry.stdout

    patch_path = tmp_path / "fix.diff"
    patch_path.write_text(
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -3,2 +3,2 @@\n"
        " def signup(user):\n"
        '-    logger.info("signup email=%s", user.email)\n'
        '+    logger.info("signup user_id=%s", user.id)\n',
        encoding="utf-8",
    )
    validated = runner.invoke(
        app,
        [
            "remediate",
            str(report_path),
            pw001.finding_id,
            "--repo",
            str(repo),
            "--patch-file",
            str(patch_path),
            "--format",
            "json",
        ],
    )
    assert validated.exit_code == 0
    data = json.loads(validated.stdout)
    assert data["status"] == "verified_resolved"
