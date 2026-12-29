"""Unit and integration tests for CheckovAdapter (PW004)."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from privward.core.discovery import discover_repository
from privward.findings.models import Category, SourceEngine
from privward.scanners.checkov_adapter import CheckovAdapter
from privward.scanners.sast_adapter import ScannerExecutionError

REPO_ROOT = Path(__file__).resolve().parents[3]
TF_FIXTURES = REPO_ROOT / "fixtures" / "terraform-examples"
HAS_CHECKOV = shutil.which("checkov") is not None


def test_missing_checkov_binary_raises_typed_error(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    discovered = discover_repository(tmp_path)
    adapter = CheckovAdapter(executable="nonexistent-checkov-bin")

    with pytest.raises(ScannerExecutionError, match="not found"):
        adapter.scan(repo_root=discovered.root, files=discovered.files, scan_id="scan_tf_err")


def test_parse_output_rejects_out_of_root_path(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.tf"
    outside.write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")

    payload = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_19",
                    "check_name": "Ensure S3 encrypted",
                    "resource": "aws_s3_bucket.b",
                    "file_abs_path": str(outside),
                    "file_line_range": [1, 1],
                }
            ]
        }
    }
    findings, warnings = CheckovAdapter()._parse_output(
        raw_json=json.dumps(payload),
        repo_root=repo.resolve(),
        scan_id="scan_tf_escape",
        timestamp=datetime(2026, 12, 29, tzinfo=UTC),
    )
    assert findings == []
    assert any("out-of-root" in w for w in warnings)


@pytest.mark.skipif(not HAS_CHECKOV, reason="checkov binary not installed")
def test_insecure_terraform_fixture_flags_s3_and_iam_checks() -> None:
    discovered = discover_repository(TF_FIXTURES / "insecure")
    result = CheckovAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        scan_id="scan_tf_insecure",
    )

    assert result.engine == SourceEngine.CHECKOV
    assert result.warnings == []
    check_ids = {f.engine_rule_id for f in result.findings}
    assert "CKV2_AWS_6" in check_ids or "CKV_AWS_145" in check_ids
    assert any(cid in check_ids for cid in ("CKV_AWS_62", "CKV_AWS_63", "CKV_AWS_355"))
    for finding in result.findings:
        assert finding.rule_id == "PW004"
        assert finding.category == Category.IAC_SECURITY
        assert finding.legal_mappings == ()


@pytest.mark.skipif(not HAS_CHECKOV, reason="checkov binary not installed")
def test_secure_terraform_fixture_has_fewer_findings_and_no_critical_iam_or_public_access() -> None:
    insecure_disc = discover_repository(TF_FIXTURES / "insecure")
    secure_disc = discover_repository(TF_FIXTURES / "secure")

    insecure_res = CheckovAdapter().scan(
        repo_root=insecure_disc.root, files=insecure_disc.files, scan_id="scan_tf_ins"
    )
    secure_res = CheckovAdapter().scan(
        repo_root=secure_disc.root, files=secure_disc.files, scan_id="scan_tf_sec"
    )

    secure_ids = {f.engine_rule_id for f in secure_res.findings}
    assert len(secure_res.findings) < len(insecure_res.findings)
    # Hardened fixture MUST clear public-access block, KMS encryption, versioning, and IAM wildcard.
    for fixed_check in ("CKV2_AWS_6", "CKV_AWS_145", "CKV_AWS_21", "CKV_AWS_62", "CKV_AWS_63"):
        assert fixed_check not in secure_ids
