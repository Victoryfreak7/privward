"""Tests for PW006 privacy inventory validator (.privward.yaml)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from privward.core.discovery import DiscoveredFile, FileLanguage, discover_repository
from privward.core.orchestrator import run_scan
from privward.findings.models import ApplicabilityStatus, Severity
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


def _write_minimal_valid_config(
    root: Path,
    *,
    processes_personal_data: bool = True,
    processors_yaml: str = "[]",
    ignore_paths_yaml: str = "[]",
) -> Path:
    cfg = root / ".privward.yaml"
    cfg.write_text(
        f"""schema_version: "1.0"
application:
  name: "drift-test-app"
  processes_personal_data: {"true" if processes_personal_data else "false"}
data_categories:
  - id: "contact"
    personal_data_types: ["email"]
    purpose: "Account auth"
    storage_locations:
      - id: "db"
        type: "postgres"
    retention_policy:
      period_days: 30
    deletion_mechanism:
      type: "api_endpoint"
    business_owner: "owner@example.com"
third_party_processors: {processors_yaml}
scanner_overrides:
  ignore_paths: {ignore_paths_yaml}
""",
        encoding="utf-8",
    )
    return cfg


def test_pw006_06_detects_undeclared_js_py_and_manifest_sdks(tmp_path: Path) -> None:
    cfg = _write_minimal_valid_config(tmp_path)
    (tmp_path / "web").mkdir()
    (tmp_path / "api").mkdir()
    (tmp_path / "web" / "analytics.ts").write_text(
        'import posthog from "posthog-js";\nposthog.init("x");\n', encoding="utf-8"
    )
    (tmp_path / "web" / "package.json").write_text(
        '{"dependencies": {"mixpanel-browser": "^2.50.0", "react": "^19.0.0"}, '
        '"devDependencies": {"amplitude-js": "^8.0.0"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "api" / "main.py").write_text(
        "from sentry_sdk import init\n", encoding="utf-8"
    )
    (tmp_path / "api" / "pyproject.toml").write_text(
        '[project]\nname = "api"\ndependencies = ["segment-analytics-python>=2.0"]\n',
        encoding="utf-8",
    )

    disc = discover_repository(tmp_path)
    res = Pw006Validator().validate(
        repo_root=disc.root, config_path=cfg, scan_id="s6", files=disc.files
    )
    drift = [f for f in res.findings if f.sub_rule_id == "PW006-06"]
    assert {f.location.symbol_context for f in drift} == {
        "posthog",
        "mixpanel",
        "sentry",
        "segment",
    }
    for finding in drift:
        assert finding.severity == Severity.LOW
        assert finding.applicability_status == ApplicabilityStatus.NEEDS_MANUAL_REVIEW
        assert "does NOT prove personal data transmission" in finding.explanation


def test_pw006_06_declared_processors_and_aliases_produce_zero_drift(tmp_path: Path) -> None:
    cfg = _write_minimal_valid_config(
        tmp_path,
        processors_yaml=(
            '\n  - name: "posthog"\n    category: "analytics"\n    dpa_signed: "yes"\n'
            '  - name: "cust_events"\n    category: "analytics"\n'
            '    sdk_packages: ["@segment/analytics-next"]\n    dpa_signed: "yes"\n'
            '  - name: "Mixpanel"\n    category: "analytics"\n    dpa_signed: "yes"\n'
        ),
    )
    (tmp_path / "app.tsx").write_text(
        'import { PostHogProvider } from "posthog-js/react";\n'
        'import { AnalyticsBrowser } from "@segment/analytics-next";\n'
        'const mp = require("mixpanel-browser");\n',
        encoding="utf-8",
    )
    disc = discover_repository(tmp_path)
    res = Pw006Validator().validate(
        repo_root=disc.root, config_path=cfg, scan_id="s7", files=disc.files
    )
    assert [f for f in res.findings if f.sub_rule_id == "PW006-06"] == []


def test_pw006_06_respects_ignore_paths_and_non_import_links(tmp_path: Path) -> None:
    cfg = _write_minimal_valid_config(tmp_path, ignore_paths_yaml='["docs/**"]')
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "demo.ts").write_text(
        'import mixpanel from "mixpanel-browser";\n', encoding="utf-8"
    )
    (tmp_path / "sponsors.tsx").write_text(
        'export const Sponsors = () => <a href="https://posthog.com">PostHog</a>;\n',
        encoding="utf-8",
    )
    disc = discover_repository(tmp_path)
    res = Pw006Validator().validate(
        repo_root=disc.root, config_path=cfg, scan_id="s8", files=disc.files
    )
    assert [f for f in res.findings if f.sub_rule_id == "PW006-06"] == []


def test_pw006_06_skipped_when_missing_config_or_opt_out(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text('import posthog from "posthog-js";\n', encoding="utf-8")
    disc = discover_repository(tmp_path)

    missing_res = Pw006Validator().validate(
        repo_root=disc.root, config_path=None, scan_id="s9a", files=disc.files
    )
    assert [f.sub_rule_id for f in missing_res.findings] == ["PW006-01"]

    cfg = _write_minimal_valid_config(tmp_path, processes_personal_data=False)
    opt_out_res = Pw006Validator().validate(
        repo_root=disc.root, config_path=cfg, scan_id="s9b", files=disc.files
    )
    assert opt_out_res.findings == []


def test_pw006_06_skips_symlink_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.ts"
    outside.write_text('import posthog from "posthog-js";\n', encoding="utf-8")
    link = repo / "linked.ts"
    link.symlink_to(outside)
    cfg = _write_minimal_valid_config(repo)
    fake_file = DiscoveredFile(
        absolute_path=link,
        relative_path="linked.ts",
        language=FileLanguage.TYPESCRIPT,
        size_bytes=outside.stat().st_size,
    )
    res = Pw006Validator().validate(
        repo_root=repo, config_path=cfg, scan_id="s10", files=[fake_file]
    )
    assert [f for f in res.findings if f.sub_rule_id == "PW006-06"] == []


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep binary not installed")
def test_pw006_06_orchestrator_wiring(tmp_path: Path) -> None:
    _write_minimal_valid_config(tmp_path)
    (tmp_path / "index.ts").write_text(
        'import posthog from "posthog-js";\nexport default posthog;\n', encoding="utf-8"
    )
    report = run_scan(tmp_path)
    drift = [f for f in report.findings if f.sub_rule_id == "PW006-06"]
    assert len(drift) == 1
    assert drift[0].location.symbol_context == "posthog"
    assert drift[0].applicability_status == ApplicabilityStatus.NEEDS_MANUAL_REVIEW
