"""Gitleaks secret-detection adapter for PW005.

Design & security guarantees (ADR-001 + Threat Model T01-T04):
- Uses ``gitleaks dir`` (``detect`` is deprecated in 8.30+) with ``--redact=100``.
- Writes JSON to a disposable temp file inside ``TemporaryDirectory`` (never
  ``/dev/stdout`` which fails under macOS sandboxing).
- Calls ``subprocess.run(..., shell=False, timeout=...)`` strictly.
- Restricts findings strictly to files accepted by ``core.discovery`` so
  symlinks, binaries, and ignored paths stay excluded.
- Redacts BOTH ``Match`` and ``Secret`` via ``findings.redactor`` as defense-in-depth.
- Classifies PW005 as ``category=security`` / ``not_dpdp_specific`` (never auto-claims
  a DPDP violation merely because a secret exists).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from privward import __version__
from privward.core.discovery import DiscoveredFile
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
    TechnicalVerificationStatus,
    compute_fingerprint,
    make_finding_id,
)
from privward.findings.redactor import redact_evidence
from privward.scanners.sast_adapter import AdapterResult, ScannerExecutionError

DEFAULT_GITLEAKS_TIMEOUT_SECONDS = 120

_CRITICAL_RULE_KEYWORDS: tuple[str, ...] = (
    "private-key",
    "aws-access-token",
    "aws-secret",
    "github-pat",
    "github-fine-grained-pat",
    "stripe-access-token",
    "gcp-api-key",
)


def _severity_for_secret_rule(rule_id: str) -> Severity:
    lower = rule_id.lower()
    if any(kw in lower for kw in _CRITICAL_RULE_KEYWORDS):
        return Severity.CRITICAL
    return Severity.HIGH


class GitleaksAdapter:
    """Runs Gitleaks filesystem secret scanning and emits redacted PW005 findings."""

    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int = DEFAULT_GITLEAKS_TIMEOUT_SECONDS,
    ) -> None:
        self._executable = executable
        self._timeout_seconds = timeout_seconds

    def _resolve_binary(self) -> str:
        if self._executable:
            resolved = shutil.which(self._executable) or (
                self._executable if Path(self._executable).is_file() else None
            )
            if resolved:
                return resolved
            raise ScannerExecutionError(f"Configured Gitleaks binary not found: {self._executable}")
        found = shutil.which("gitleaks")
        if not found:
            raise ScannerExecutionError(
                "Gitleaks binary not found on PATH. Install Gitleaks 8.30+ (see docs/ADR-001)."
            )
        return found

    def _get_version(self, binary: str) -> str | None:
        try:
            proc = subprocess.run(  # noqa: S603
                [binary, "version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return proc.stdout.strip() or None

    def scan(
        self,
        *,
        repo_root: Path,
        files: list[DiscoveredFile],
        scan_id: str,
    ) -> AdapterResult:
        """Scan ``repo_root`` with Gitleaks and return redacted PW005 findings."""
        start = time.monotonic()
        root = repo_root.resolve(strict=True)
        if not files:
            return AdapterResult(engine=SourceEngine.GITLEAKS, duration_ms=0)

        allowed_rel_paths = {item.relative_path for item in files}
        binary = self._resolve_binary()
        version = self._get_version(binary)
        timestamp = datetime.now(UTC)

        with tempfile.TemporaryDirectory(prefix="privward-gitleaks-") as tmpdir:
            report_path = Path(tmpdir) / "report.json"
            cmd = [
                binary,
                "dir",
                str(root),
                "--redact=100",
                "--no-banner",
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--exit-code",
                "0",
            ]
            try:
                proc = subprocess.run(  # noqa: S603
                    cmd,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout_seconds,
                    cwd=root,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise ScannerExecutionError(
                    f"Gitleaks timed out after {self._timeout_seconds}s."
                ) from exc
            except OSError as exc:
                raise ScannerExecutionError(f"Failed to execute Gitleaks: {exc}") from exc

            if proc.returncode != 0:
                stderr_preview = (proc.stderr or proc.stdout).strip()[:400]
                raise ScannerExecutionError(
                    f"Gitleaks exited with code {proc.returncode}: {stderr_preview}"
                )

            raw_json = report_path.read_text(encoding="utf-8") if report_path.is_file() else "[]"

        findings, warnings = self._parse_output(
            raw_json=raw_json,
            repo_root=root,
            allowed_rel_paths=allowed_rel_paths,
            scan_id=scan_id,
            timestamp=timestamp,
        )

        duration_ms = int((time.monotonic() - start) * 1000)
        ordered = sorted(
            findings,
            key=lambda f: (f.location.file_path, f.location.start_line, f.sub_rule_id),
        )
        return AdapterResult(
            engine=SourceEngine.GITLEAKS,
            findings=ordered,
            warnings=warnings,
            duration_ms=duration_ms,
            engine_version=version,
        )

    def _parse_output(
        self,
        *,
        raw_json: str,
        repo_root: Path,
        allowed_rel_paths: set[str],
        scan_id: str,
        timestamp: datetime,
    ) -> tuple[list[Finding], list[str]]:
        if not raw_json.strip():
            return [], []
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ScannerExecutionError(f"Invalid JSON from Gitleaks: {exc}") from exc

        if payload is None:
            return [], []
        if not isinstance(payload, list):
            raise ScannerExecutionError("Unexpected Gitleaks JSON root type.")

        findings_by_fp: dict[str, Finding] = {}
        warnings: list[str] = []

        for item in payload:
            if not isinstance(item, dict):
                continue
            finding = self._normalize_leak(
                item=item,
                repo_root=repo_root,
                allowed_rel_paths=allowed_rel_paths,
                scan_id=scan_id,
                timestamp=timestamp,
                warnings=warnings,
            )
            if finding is not None:
                findings_by_fp.setdefault(finding.fingerprint, finding)

        return list(findings_by_fp.values()), warnings

    def _normalize_leak(
        self,
        *,
        item: dict[str, Any],
        repo_root: Path,
        allowed_rel_paths: set[str],
        scan_id: str,
        timestamp: datetime,
        warnings: list[str],
    ) -> Finding | None:
        raw_file = item.get("File")
        if not isinstance(raw_file, str):
            return None

        candidate = Path(raw_file)
        if not candidate.is_absolute():
            candidate = repo_root / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            warnings.append(f"Skipped unreadable Gitleaks path: {raw_file}")
            return None

        if not resolved.is_relative_to(repo_root):
            warnings.append(f"Rejected out-of-root Gitleaks path: {raw_file}")
            return None

        rel_posix = resolved.relative_to(repo_root).as_posix()
        # Enforce discovery allowlist (honors .gitignore, .privwardignore, symlinks, size cap).
        if rel_posix not in allowed_rel_paths:
            return None

        rule_id = str(item.get("RuleID", "generic-secret")).strip()
        description = str(item.get("Description", f"Possible secret ({rule_id})")).strip()
        start_line = max(1, int(item.get("StartLine", 1)))
        end_line = max(start_line, int(item.get("EndLine", start_line)))
        start_col = item.get("StartColumn")
        end_col = item.get("EndColumn")

        raw_secret = str(item.get("Secret", ""))
        raw_match = str(item.get("Match", ""))
        secrets_to_scrub = tuple(s for s in (raw_secret, raw_match) if s and s != "REDACTED")

        # Never emit unredacted Match/Secret into evidence or fingerprints.
        placeholder = f"rule={rule_id} match=[REDACTED:secret]"
        evidence = redact_evidence(
            Evidence(
                snippet=placeholder,
                redacted=True,
                redaction_reason="gitleaks_secret_redacted",
                data_types_suspected=("credential",),
                sink_type="source_code_secret",
            ),
            extra_secrets=secrets_to_scrub,
        )

        sub_rule_id = f"PW005-SECRET-{rule_id.upper().replace('_', '-')}"
        gl_fp = str(item.get("Fingerprint", f"{rel_posix}:{rule_id}:{start_line}"))
        fingerprint = compute_fingerprint(
            rule_id="PW005",
            sub_rule_id=sub_rule_id,
            file_path=rel_posix,
            symbol_context=rule_id,
            line_text=gl_fp,
        )

        return Finding(
            finding_id=make_finding_id(fingerprint),
            fingerprint=fingerprint,
            rule_id="PW005",
            sub_rule_id=sub_rule_id,
            source_engine=SourceEngine.GITLEAKS,
            engine_rule_id=rule_id,
            title=f"Potential exposed secret: {description}",
            category=Category.SECURITY,
            severity=_severity_for_secret_rule(rule_id),
            confidence=Confidence.HIGH,
            location=Location(
                file_path=rel_posix,
                start_line=start_line,
                end_line=end_line,
                start_column=(
                    int(start_col) if isinstance(start_col, int) and start_col >= 1 else None
                ),
                end_column=int(end_col) if isinstance(end_col, int) and end_col >= 1 else None,
                symbol_context=rule_id,
            ),
            evidence=evidence,
            explanation=(
                f"Gitleaks detector `{rule_id}` matched a potential hardcoded credential. "
                "Secret material has been redacted from this report."
            ),
            potential_impact=(
                "Exposed credentials can allow unauthorized access to cloud APIs, repositories, "
                "or datastores. Classified as a general security finding (not automatically a "
                "DPDP violation unless tied to personal-data systems after triage)."
            ),
            suggested_remediation=(
                "Revoke and rotate the credential immediately, remove it from code and Git "
                "history, and inject it at runtime via environment variables or a secrets manager."
            ),
            legal_mappings=(),  # General security; not auto-mapped to DPDP violation.
            applicability_status=ApplicabilityStatus.NOT_DPDP_SPECIFIC,
            technical_verification_status=TechnicalVerificationStatus.PATTERN_CONFIRMED,
            scan_metadata=ScanMetadata(
                scan_id=scan_id,
                timestamp_utc=timestamp,
                scanner_version=__version__,
                catalogue_version=None,
            ),
        )
