"""Unit and integration tests for GitleaksAdapter (PW005)."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from privward.core.discovery import discover_repository
from privward.findings.models import ApplicabilityStatus, Category, SourceEngine
from privward.scanners.gitleaks_adapter import GitleaksAdapter
from privward.scanners.sast_adapter import ScannerExecutionError

HAS_GITLEAKS = shutil.which("gitleaks") is not None


def _synthetic_gh_token() -> str:
    # Assembled at runtime so no token-shaped literal is committed to Git.
    return "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def test_missing_gitleaks_binary_raises_typed_error(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    discovered = discover_repository(tmp_path)
    adapter = GitleaksAdapter(executable="nonexistent-gitleaks-bin")

    with pytest.raises(ScannerExecutionError, match="not found"):
        adapter.scan(repo_root=discovered.root, files=discovered.files, scan_id="scan_gl_err")


def test_parse_output_enforces_allowlist_and_redacts_raw_secret(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    kept = repo / "app.py"
    kept.write_text("x = 1\n", encoding="utf-8")
    ignored = repo / "ignored.py"
    ignored.write_text("x = 2\n", encoding="utf-8")
    secret = _synthetic_gh_token()

    payload = [
        {
            "File": str(kept),
            "RuleID": "github-pat",
            "Description": "GitHub PAT",
            "StartLine": 1,
            "EndLine": 1,
            "StartColumn": 1,
            "EndColumn": 40,
            "Match": f'TOKEN = "{secret}"',
            "Secret": secret,
            "Fingerprint": "app.py:github-pat:1",
        },
        {
            "File": str(ignored),
            "RuleID": "github-pat",
            "Description": "Should be excluded by discovery allowlist",
            "StartLine": 1,
            "EndLine": 1,
            "Match": secret,
            "Secret": secret,
        },
    ]

    findings, warnings = GitleaksAdapter()._parse_output(
        raw_json=json.dumps(payload),
        repo_root=repo.resolve(),
        allowed_rel_paths={"app.py"},
        scan_id="scan_gl_unit",
        timestamp=datetime(2026, 12, 29, tzinfo=UTC),
    )

    assert warnings == []
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "PW005"
    assert finding.category == Category.SECURITY
    assert finding.applicability_status == ApplicabilityStatus.NOT_DPDP_SPECIFIC
    assert finding.evidence.redacted is True
    assert secret not in finding.model_dump_json()


@pytest.mark.skipif(not HAS_GITLEAKS, reason="gitleaks binary not installed")
def test_gitleaks_detects_synthetic_secret_and_never_leaks_value(tmp_path: Path) -> None:
    secret = _synthetic_gh_token()
    (tmp_path / "settings.py").write_text(f'TOKEN = "{secret}"\n', encoding="utf-8")
    discovered = discover_repository(tmp_path)

    result = GitleaksAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        scan_id="scan_gl_int",
    )

    assert result.engine == SourceEngine.GITLEAKS
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "PW005"
    assert finding.category == Category.SECURITY
    assert finding.applicability_status == ApplicabilityStatus.NOT_DPDP_SPECIFIC
    assert finding.location.file_path == "settings.py"
    assert finding.location.start_line == 1
    assert secret not in finding.model_dump_json()
