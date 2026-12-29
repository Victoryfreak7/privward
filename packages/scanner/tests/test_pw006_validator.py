"""Tests for PW006 privacy inventory validator (.privward.yaml)."""

from __future__ import annotations

from pathlib import Path

from privward.findings.models import Severity
from privward.scanners.pw006_validator import Pw006Validator


def test_missing_config_emits_info_advisory(tmp_path: Path) -> None:
    res = Pw006Validator().validate(repo_root=tmp_path, config_path=None, scan_id="s1")
    assert len(res.findings) == 1
    finding = res.findings[0]
    assert finding.sub_rule_id == "PW006-01"
    assert finding.severity == Severity.INFO
    assert "does NOT prove legal non-compliance" in finding.explanation


def test_opt_out_processes_personal_data_false_emits_zero_findings(tmp_path: Path) -> None:
    cfg = tmp_path / ".privward.yaml"
    cfg.write_text(
        'schema_version: "1.0"\n'
        "application:\n"
        '  name: "pure-math-lib"\n'
        "  processes_personal_data: false\n",
        encoding="utf-8",
    )
    res = Pw006Validator().validate(repo_root=tmp_path, config_path=cfg, scan_id="s2")
    assert res.findings == []


def test_invalid_schema_emits_pw006_02(tmp_path: Path) -> None:
    cfg = tmp_path / ".privward.yaml"
    cfg.write_text('schema_version: "2.0"\nunknown_key: true\n', encoding="utf-8")
    res = Pw006Validator().validate(repo_root=tmp_path, config_path=cfg, scan_id="s3")
    assert [f.sub_rule_id for f in res.findings] == ["PW006-02"]


def test_empty_categories_emits_pw006_03(tmp_path: Path) -> None:
    cfg = tmp_path / ".privward.yaml"
    cfg.write_text(
        'schema_version: "1.0"\n'
        "application:\n"
        '  name: "saas-app"\n'
        "  processes_personal_data: true\n"
        "data_categories: []\n",
        encoding="utf-8",
    )
    res = Pw006Validator().validate(repo_root=tmp_path, config_path=cfg, scan_id="s4")
    assert [f.sub_rule_id for f in res.findings] == ["PW006-03"]


def test_incomplete_category_and_unsigned_dpa_emit_pw006_04_and_05(tmp_path: Path) -> None:
    cfg = tmp_path / ".privward.yaml"
    cfg.write_text(
        """
schema_version: "1.0"
application:
  name: "acme-api"
  processes_personal_data: true
data_categories:
  - id: "customer_email"
    personal_data_types: ["email"]
third_party_processors:
  - name: "mixpanel"
    category: "analytics"
    data_categories_shared: ["customer_email"]
    dpa_signed: "unknown"
""",
        encoding="utf-8",
    )
    res = Pw006Validator().validate(repo_root=tmp_path, config_path=cfg, scan_id="s5")
    sub_ids = {f.sub_rule_id for f in res.findings}
    assert sub_ids == {"PW006-04", "PW006-05"}
