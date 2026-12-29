"""Unit and integration tests for CheckovAdapter (PW004)."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from privward.core.discovery import DiscoveredFile, FileLanguage, discover_repository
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


def test_staged_multidir_runs_single_checkov_invocation_and_filters_example_ckv_tf_1(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "mod_a").mkdir(parents=True)
    (repo / "mod_b").mkdir(parents=True)
    (repo / "examples" / "demo").mkdir(parents=True)
    outside = tmp_path / "secret.tf"
    outside.write_text('resource "aws_s3_bucket" "secret" {}\n', encoding="utf-8")

    file_a = repo / "mod_a" / "main.tf"
    file_b = repo / "mod_b" / "main.tf"
    file_ex = repo / "examples" / "demo" / "main.tf"
    file_a.write_text('module "x" { source = "terraform-aws-modules/vpc/aws" }\n', encoding="utf-8")
    file_b.write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    file_ex.write_text(
        'module "y" { source = "terraform-aws-modules/kms/aws" }\n', encoding="utf-8"
    )
    link = repo / "mod_b" / "escape.tf"
    link.symlink_to(outside)

    discovered_files = [
        DiscoveredFile(
            relative_path="mod_a/main.tf",
            absolute_path=file_a,
            language=FileLanguage.TERRAFORM,
            size_bytes=file_a.stat().st_size,
        ),
        DiscoveredFile(
            relative_path="mod_b/main.tf",
            absolute_path=file_b,
            language=FileLanguage.TERRAFORM,
            size_bytes=file_b.stat().st_size,
        ),
        DiscoveredFile(
            relative_path="examples/demo/main.tf",
            absolute_path=file_ex,
            language=FileLanguage.TERRAFORM,
            size_bytes=file_ex.stat().st_size,
        ),
        DiscoveredFile(
            relative_path="mod_b/escape.tf",
            absolute_path=link,
            language=FileLanguage.TERRAFORM,
            size_bytes=10,
        ),
    ]

    scan_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="3.4.20\n", stderr="")
        scan_calls.append(cmd)
        dir_idx = cmd.index("--directory") + 1
        staged_root = Path(cmd[dir_idx])
        assert (staged_root / "mod_a" / "main.tf").is_file()
        assert (staged_root / "mod_b" / "main.tf").is_file()
        assert (staged_root / "examples" / "demo" / "main.tf").is_file()
        assert not (staged_root / "mod_b" / "escape.tf").exists()
        payload = {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_TF_1",
                        "check_name": "Pin module source",
                        "resource": "module.x",
                        "file_abs_path": str(staged_root / "mod_a" / "main.tf"),
                        "file_line_range": [1, 1],
                    },
                    {
                        "check_id": "CKV_TF_1",
                        "check_name": "Pin module source",
                        "resource": "module.y",
                        "file_abs_path": str(staged_root / "examples" / "demo" / "main.tf"),
                        "file_line_range": [1, 1],
                    },
                    {
                        "check_id": "CKV_AWS_19",
                        "check_name": "Ensure S3 encrypted",
                        "resource": "aws_s3_bucket.demo",
                        "file_abs_path": str(staged_root / "examples" / "demo" / "main.tf"),
                        "file_line_range": [1, 1],
                    },
                ]
            }
        }
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(payload), stderr="")

    with patch("privward.scanners.checkov_adapter.subprocess.run", side_effect=fake_run):
        res_default = CheckovAdapter(executable="/bin/echo").scan(
            repo_root=repo,
            files=discovered_files,
            scan_id="scan_staged_default",
        )
        res_include = CheckovAdapter(
            executable="/bin/echo", include_example_checks=True
        ).scan(
            repo_root=repo,
            files=discovered_files,
            scan_id="scan_staged_all",
        )

    assert len(scan_calls) == 2  # Exactly 1 invocation per multi-dir scan() call!
    assert any("symlink" in w for w in res_default.warnings)
    default_pairs = {(f.engine_rule_id, f.location.file_path) for f in res_default.findings}
    assert default_pairs == {
        ("CKV_TF_1", "mod_a/main.tf"),
        ("CKV_AWS_19", "examples/demo/main.tf"),
    }
    include_pairs = {(f.engine_rule_id, f.location.file_path) for f in res_include.findings}
    assert ("CKV_TF_1", "examples/demo/main.tf") in include_pairs


def test_deduplicates_caller_expanded_checkov_findings_per_line(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    tf_file = repo / "main.tf"
    tf_file.write_text('resource "aws_s3_bucket" "this" {}\n', encoding="utf-8")
    discovered_files = [
        DiscoveredFile(
            relative_path="main.tf",
            absolute_path=tf_file,
            language=FileLanguage.TERRAFORM,
            size_bytes=tf_file.stat().st_size,
        )
    ]

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="3.4.20\n", stderr="")
        staged_root = Path(cmd[cmd.index("--directory") + 1])
        staged_tf = str(staged_root / "main.tf")
        payload = {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_19",
                        "check_name": "Ensure S3 encrypted",
                        "resource": "module.ex_b.aws_s3_bucket.this",
                        "file_abs_path": staged_tf,
                        "file_line_range": [1, 1],
                    },
                    {
                        "check_id": "CKV_AWS_19",
                        "check_name": "Ensure S3 encrypted",
                        "resource": "module.ex_a.aws_s3_bucket.this",
                        "file_abs_path": staged_tf,
                        "file_line_range": [1, 1],
                    },
                    {
                        "check_id": "CKV_AWS_145",
                        "check_name": "Ensure S3 KMS encrypted",
                        "resource": "module.ex_a.aws_s3_bucket.this",
                        "file_abs_path": staged_tf,
                        "file_line_range": [1, 1],
                    },
                ]
            }
        }
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(payload), stderr="")

    with patch("privward.scanners.checkov_adapter.subprocess.run", side_effect=fake_run):
        res = CheckovAdapter(executable="/bin/echo").scan(
            repo_root=repo,
            files=discovered_files,
            scan_id="scan_dedup",
        )

    assert res.warnings == []
    assert len(res.findings) == 2
    by_check = {f.engine_rule_id: f for f in res.findings}
    assert set(by_check) == {"CKV_AWS_19", "CKV_AWS_145"}
    # Deterministic canonical pick chooses module.ex_a before module.ex_b.
    assert by_check["CKV_AWS_19"].location.symbol_context == "module.ex_a.aws_s3_bucket.this"
