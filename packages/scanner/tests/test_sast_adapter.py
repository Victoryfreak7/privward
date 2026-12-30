"""Unit and integration tests for OpengrepAdapter and PW001-PW003 rules."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from privward.core.discovery import discover_repository
from privward.findings.models import Confidence, Severity, TechnicalVerificationStatus
from privward.scanners.sast_adapter import OpengrepAdapter, ScannerExecutionError

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "fixtures"
RULES_DIR = REPO_ROOT / "rules" / "semgrep"
MANIFEST_PATH = FIXTURES_DIR / "expected_findings.yaml"

HAS_OPENGREP = shutil.which("opengrep") is not None


def _load_manifest() -> dict[str, Any]:
    data = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_missing_binary_raises_typed_error(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    discovered = discover_repository(tmp_path)
    adapter = OpengrepAdapter(executable="definitely-nonexistent-opengrep-bin")

    with pytest.raises(ScannerExecutionError, match="not found"):
        adapter.scan(
            repo_root=discovered.root,
            files=discovered.files,
            rules_dir=RULES_DIR,
            scan_id="scan_missing_bin",
        )


def test_parse_output_rejects_out_of_root_path(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("logger.info(user.email)\n", encoding="utf-8")

    payload = {
        "errors": [],
        "results": [
            {
                "check_id": "privward.python.pw001.log-pii-taint",
                "path": str(outside),
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 20},
                "extra": {
                    "severity": "WARNING",
                    "message": "PII log",
                    "lines": "logger.info(user.email)",
                    "metadata": {"pw_rule_id": "PW001", "pw_sub_rule_id": "PW001-PY-LOG-TAINT"},
                },
            }
        ],
    }

    adapter = OpengrepAdapter()
    findings, warnings = adapter._parse_output(
        raw_json=json.dumps(payload),
        repo_root=repo.resolve(),
        scan_id="scan_escape",
        timestamp=datetime(2026, 12, 29, tzinfo=UTC),
    )
    assert findings == []
    assert any("out-of-root" in w for w in warnings)


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
@pytest.mark.parametrize("suite_name", ["vulnerable-python", "vulnerable-nextjs"])
def test_vulnerable_fixtures_match_expected_findings(suite_name: str) -> None:
    manifest = _load_manifest()["suites"][suite_name]
    target = FIXTURES_DIR / suite_name
    discovered = discover_repository(target)

    result = OpengrepAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        rules_dir=RULES_DIR,
        scan_id=f"scan_{suite_name}",
    )

    assert result.warnings == []
    actual_pairs = {
        (f.rule_id, f.location.file_path, f.location.start_line) for f in result.findings
    }
    expected_pairs = {
        (item["rule_id"], item["file"], item["line"]) for item in manifest["expected"]
    }

    missing = expected_pairs - actual_pairs
    assert not missing, f"Missed expected findings in {suite_name}: {missing}; got {actual_pairs}"

    for forbidden in manifest.get("must_not_match_lines", []):
        bad_hits = [
            f
            for f in result.findings
            if f.location.file_path == forbidden["file"]
            and f.location.start_line in set(forbidden["lines"])
        ]
        assert not bad_hits, f"False positives on safe lines in {suite_name}: {bad_hits}"

    for finding in result.findings:
        if finding.rule_id == "PW003":
            assert finding.technical_verification_status == (
                TechnicalVerificationStatus.NEEDS_RUNTIME_CHECK
            )
        assert finding.legal_mappings == ()  # Kept strictly separate for Phase 2 catalogue.


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
@pytest.mark.parametrize("suite_name", ["secure-python", "secure-nextjs"])
def test_secure_fixtures_produce_zero_false_positives(suite_name: str) -> None:
    target = FIXTURES_DIR / suite_name
    discovered = discover_repository(target)

    result = OpengrepAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        rules_dir=RULES_DIR,
        scan_id=f"scan_{suite_name}",
    )

    assert result.warnings == []
    assert result.findings == [], (
        f"Unexpected false positives in {suite_name}: "
        f"{[(f.rule_id, f.location.start_line, f.evidence.snippet) for f in result.findings]}"
    )


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_pw001_tuning_suppresses_known_fps_without_weakening_real_leaks(tmp_path: Path) -> None:
    """Cardinality sanitizers and method-call exclusions drop FPs while keeping PII hits."""
    py_file = tmp_path / "sample.py"
    py_file.write_text(
        "\n".join(
            [
                "import logging",
                "logger = logging.getLogger(__name__)",
                "",
                "def check(user, fake, rows):",
                "    logger.info(len(user.email))",
                "    rewrites = [{'id': r.id, 'email': r.email} for r in rows]",
                "    logger.info(f'rewritten={len(rewrites)}')",
                "    logger.info(fake.email())",
                "    logger.info(bool(user.email))",
                "    logger.info(user.email)",
                "    logger.info(user.email.strip())",
                "    logger.info(f'len={len(rows)} email={user.email}')",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    js_file = tmp_path / "sample.ts"
    js_file.write_text(
        "\n".join(
            [
                "declare const faker: any;",
                "declare const user: any;",
                "declare const items: any[];",
                "function demo() {",
                "  console.log(user.email.length);",
                "  const email = faker.internet.email();",
                "  console.error('Duplicate email', email);",
                "  items.push({ email: faker.internet.email() });",
                "  console.log('Seeded invitations', items.length);",
                "  console.log(Boolean(user.email));",
                "  console.log(typeof user.email);",
                "  console.log('Deleting user:', user.email);",
                "  console.log('User deleted:', user.email);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    discovered = discover_repository(tmp_path)
    result = OpengrepAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        rules_dir=RULES_DIR,
        scan_id="scan_pw001_tuning",
    )

    assert result.warnings == []
    hits = {(f.rule_id, f.location.file_path, f.location.start_line) for f in result.findings}
    assert hits == {
        ("PW001", "sample.py", 10),
        ("PW001", "sample.py", 11),
        ("PW001", "sample.py", 12),
        ("PW001", "sample.ts", 12),
        ("PW001", "sample.ts", 13),
    }, f"Unexpected PW001 hits: {sorted(hits)}"


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_pw001_otp_logging_and_pw002_auth_token_storage_gaps_closed(tmp_path: Path) -> None:
    """Catch OTP verification code logs and browser auth-token storage without UI noise."""
    py_file = tmp_path / "otp.py"
    py_file.write_text(
        "\n".join(
            [
                "import logging",
                "logger = logging.getLogger(__name__)",
                "",
                "def send(vid, code, otp):",
                "    logger.warning(",
                "        'Email verification requested',",
                "        email_verification_id=vid,",
                "        code=code,",
                "    )",
                "    logger.info('Sending challenge', otp_code=otp)",
                "    logger.error('HTTP request failed', code=500)",
                "    logger.warning('Email verification failed', code=None)",
                "    logger.info('OTP stats', otp=len(otp))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ts_file = tmp_path / "storage.ts"
    ts_file.write_text(
        "\n".join(
            [
                "const AUTH_TOKEN = 'app.auth';",
                "const LOCALE_CONFIG = 'app.locale';",
                "declare function setItem(k: string, v: any): void;",
                "function demo(tok: string, val: string) {",
                "  sessionStorage.setItem('app.partial-token', tok);",
                "  localStorage.setItem('access_token', tok);",
                "  setItem(AUTH_TOKEN, tok);",
                "  localStorage.setItem('theme', 'dark');",
                "  localStorage.setItem('locale', 'en');",
                "  localStorage.setItem('sidebar_collapsed', 'true');",
                "  localStorage.setItem('onboarding_step', '2');",
                "  setItem(LOCALE_CONFIG, val);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    discovered = discover_repository(tmp_path)
    result = OpengrepAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        rules_dir=RULES_DIR,
        scan_id="scan_oos_gaps",
    )

    assert result.warnings == []
    hits = {
        (f.rule_id, f.sub_rule_id, f.location.file_path, f.location.start_line)
        for f in result.findings
    }
    assert hits == {
        ("PW001", "PW001-PY-LOG-OTP", "otp.py", 5),
        ("PW001", "PW001-PY-LOG-OTP", "otp.py", 10),
        ("PW002", "PW002-JS-STORAGE-TOKEN", "storage.ts", 5),
        ("PW002", "PW002-JS-STORAGE-TOKEN", "storage.ts", 6),
        ("PW002", "PW002-JS-STORAGE-TOKEN", "storage.ts", 7),
    }, f"Unexpected gap-closure hits: {sorted(hits)}"


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_pw002_test_files_are_downgraded_to_info_low(tmp_path: Path) -> None:
    """PW002 stays visible in test files but is downgraded to INFO/LOW with context note."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    prod = src_dir / "Login.tsx"
    test = src_dir / "Login.test.tsx"
    snippet = (
        "function save(email: string, tok: string) {\n"
        "  localStorage.setItem('user_email', email);\n"
        "  sessionStorage.setItem('access_token', tok);\n"
        "}\n"
    )
    prod.write_text(snippet, encoding="utf-8")
    test.write_text(snippet, encoding="utf-8")

    discovered = discover_repository(tmp_path)
    result = OpengrepAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        rules_dir=RULES_DIR,
        scan_id="scan_pw002_test_downgrade",
    )

    assert result.warnings == []
    by_key = {(f.location.file_path, f.sub_rule_id): f for f in result.findings}

    prod_pii = by_key[("src/Login.tsx", "PW002-JS-BROWSER-STORAGE")]
    assert prod_pii.severity == Severity.MEDIUM
    assert prod_pii.confidence == Confidence.MEDIUM
    assert "test-file context" not in prod_pii.explanation

    prod_tok = by_key[("src/Login.tsx", "PW002-JS-STORAGE-TOKEN")]
    assert prod_tok.severity == Severity.HIGH

    test_pii = by_key[("src/Login.test.tsx", "PW002-JS-BROWSER-STORAGE")]
    assert test_pii.severity == Severity.INFO
    assert test_pii.confidence == Confidence.LOW
    assert "test-file context: verify no real token/PII" in test_pii.explanation

    test_tok = by_key[("src/Login.test.tsx", "PW002-JS-STORAGE-TOKEN")]
    assert test_tok.severity == Severity.INFO
    assert test_tok.confidence == Confidence.LOW
    assert "test-file context: verify no real token/PII" in test_tok.explanation


@pytest.mark.skipif(not HAS_OPENGREP, reason="opengrep binary not installed")
def test_pw003_config_and_identify_rules_catch_risks_without_false_positives(
    tmp_path: Path,
) -> None:
    """Catch unmasked Sentry Replay, Mixpanel ignore_dnt, and posthog.identify PII."""
    ts_file = tmp_path / "telemetry.ts"
    ts_file.write_text(
        "\n".join(
            [
                "declare const Sentry: any;",
                "declare const mixpanel: any;",
                "declare const posthog: any;",
                "function init(user: any, tok: string) {",
                "  Sentry.replayIntegration({ maskAllText: false, blockAllMedia: false });",
                "  Sentry.replayIntegration({ maskAllInputs: false });",
                "  mixpanel.init(tok, { ignore_dnt: true, track_pageview: true });",
                "  posthog.identify(user.id, { email: user.email });",
                "  Sentry.replayIntegration({ maskAllText: true, maskAllInputs: true });",
                "  Sentry.replayIntegration();",
                "  mixpanel.init(tok, { ignore_dnt: false });",
                "  mixpanel.init(tok, { track_pageview: true });",
                "  posthog.identify(user.id, { plan: 'starter' });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    py_file = tmp_path / "telemetry.py"
    py_file.write_text(
        "posthog.group_identify('server', server_id, properties=server_properties)\n",
        encoding="utf-8",
    )

    discovered = discover_repository(tmp_path)
    result = OpengrepAdapter().scan(
        repo_root=discovered.root,
        files=discovered.files,
        rules_dir=RULES_DIR,
        scan_id="scan_pw003_gaps",
    )

    assert result.warnings == []
    hits = {
        (f.rule_id, f.sub_rule_id, f.location.file_path, f.location.start_line)
        for f in result.findings
    }
    assert hits == {
        ("PW003", "PW003-JS-SENTRY-REPLAY-UNMASKED", "telemetry.ts", 5),
        ("PW003", "PW003-JS-SENTRY-REPLAY-UNMASKED", "telemetry.ts", 6),
        ("PW003", "PW003-JS-MIXPANEL-IGNORE-DNT", "telemetry.ts", 7),
        ("PW003", "PW003-JS-ANALYTICS-PII", "telemetry.ts", 8),
    }, f"Unexpected PW003 hits: {sorted(hits)}"

