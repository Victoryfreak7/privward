"""Checkov IaC adapter for PW004 (Terraform AWS storage, encryption, IAM).

Design & security guarantees (ADR-001 + Threat Model T01-T04):
- Uses Checkov 3.4+ with ``--directory <staged_root> --framework terraform``
  and ``--skip-download --output json``.
- Stages only pre-validated regular ``.tf`` files from ``core.discovery`` (zero symlinks)
  into a single ephemeral ``TemporaryDirectory`` so Checkov runs once across multi-dir repos.
- Calls ``subprocess.run(..., shell=False, timeout=...)`` strictly.
- Maps staged paths back to ``repo_root`` and verifies every reported path resolves
  strictly inside ``repo_root``.
- Redacts extracted code blocks via ``findings.redactor.redact_evidence``.
- By default, suppresses only ``CKV_TF_1`` (unpinned module source commit hash) inside
  ``examples/``, ``tests/``, and ``fixtures/`` directories — never hiding storage,
  public-access, encryption, or IAM findings anywhere.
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
from privward.core.discovery import DiscoveredFile, FileLanguage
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

DEFAULT_CHECKOV_TIMEOUT_SECONDS = 180
DEFAULT_TF_BATCH_SIZE = 100
_EXAMPLE_PATH_PARTS: frozenset[str] = frozenset(
    {"examples", "example", "tests", "test", "fixtures"}
)
# Hygiene-only checks suppressed in example/test/fixture paths when include_example_checks=False.
_EXAMPLE_HYGIENE_CHECKS: frozenset[str] = frozenset({"CKV_TF_1"})

# Explicit severities for high-signal AWS storage/IAM rules (fallback: MEDIUM).
_CRITICAL_CHECKS: frozenset[str] = frozenset(
    {
        "CKV_AWS_20",  # S3 bucket ACL public read/write
        "CKV_AWS_57",  # S3 bucket ACL allows WRITE
        "CKV_AWS_62",  # IAM policies should not allow full "*" admin privileges
        "CKV_AWS_63",  # IAM policies should not allow "*" actions
        "CKV_AWS_289",  # IAM policy permissions management
        "CKV_AWS_290",  # IAM policy write access without constraints
        "CKV_AWS_355",  # No wildcard resource in IAM statements
    }
)
_HIGH_CHECKS: frozenset[str] = frozenset(
    {
        "CKV_AWS_19",  # S3 encryption at rest
        "CKV_AWS_145",  # S3 KMS encryption
        "CKV_AWS_53",  # Block public ACLs
        "CKV_AWS_54",  # Block public policy
        "CKV_AWS_55",  # Ignore public ACLs
        "CKV_AWS_56",  # Restrict public buckets
        "CKV2_AWS_6",  # S3 public access block resource attached
        "CKV_AWS_288",  # IAM data exfiltration
    }
)
_LOW_CHECKS: frozenset[str] = frozenset(
    {
        "CKV2_AWS_61",  # S3 lifecycle configuration
        "CKV2_AWS_62",  # S3 event notifications
        "CKV_AWS_144",  # Cross-region replication
    }
)


def _severity_for_check(check_id: str, raw_severity: object) -> Severity:
    if isinstance(raw_severity, str):
        try:
            return Severity(raw_severity.lower())
        except ValueError:
            pass
    upper = check_id.upper()
    if upper in _CRITICAL_CHECKS:
        return Severity.CRITICAL
    if upper in _HIGH_CHECKS:
        return Severity.HIGH
    if upper in _LOW_CHECKS:
        return Severity.LOW
    return Severity.MEDIUM


def _format_code_block(code_block: object) -> str:
    if not isinstance(code_block, list):
        return ""
    lines: list[str] = []
    for entry in code_block[:8]:
        if isinstance(entry, list) and len(entry) >= 2:
            lines.append(f"{entry[0]}: {str(entry[1]).rstrip()}")
    return "\n".join(lines).strip()


def _is_example_path(rel_posix: str) -> bool:
    parent_parts = Path(rel_posix).parts[:-1]
    return any(part.lower() in _EXAMPLE_PATH_PARTS for part in parent_parts)


class CheckovAdapter:
    """Runs Checkov offline Terraform scans against discovered IaC files."""

    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int = DEFAULT_CHECKOV_TIMEOUT_SECONDS,
        batch_size: int = DEFAULT_TF_BATCH_SIZE,
        include_example_checks: bool = False,
    ) -> None:
        self._executable = executable
        self._timeout_seconds = timeout_seconds
        # Retained for backwards compatibility; staged --directory runs Checkov once.
        self._batch_size = batch_size
        self._include_example_checks = include_example_checks

    def _resolve_binary(self) -> str:
        if self._executable:
            resolved = shutil.which(self._executable) or (
                self._executable if Path(self._executable).is_file() else None
            )
            if resolved:
                return resolved
            raise ScannerExecutionError(f"Configured Checkov binary not found: {self._executable}")
        found = shutil.which("checkov")
        if not found:
            raise ScannerExecutionError(
                "Checkov binary not found on PATH. Install Checkov 3.4+ (see docs/ADR-001)."
            )
        return found

    def _get_version(self, binary: str) -> str | None:
        try:
            proc = subprocess.run(  # noqa: S603
                [binary, "--version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=20,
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
        """Scan eligible ``.tf`` files and return normalized redacted PW004 findings."""
        start = time.monotonic()
        root = repo_root.resolve(strict=True)
        tf_files = [
            item.absolute_path
            for item in files
            if item.language == FileLanguage.TERRAFORM
            and item.absolute_path.suffix.lower() == ".tf"
        ]
        if not tf_files:
            return AdapterResult(engine=SourceEngine.CHECKOV, duration_ms=0)

        binary = self._resolve_binary()
        version = self._get_version(binary)
        timestamp = datetime.now(UTC)

        findings_by_fp: dict[str, Finding] = {}
        warnings: list[str] = []

        # Stage only validated regular .tf files into one ephemeral directory so Checkov
        # parses the entire repo in a single subprocess instead of once per subdirectory.
        with tempfile.TemporaryDirectory(prefix="privward_tf_") as tmp_dir:
            staged_root = Path(tmp_dir).resolve(strict=True)
            staged_count = 0
            for tf_path in sorted(tf_files):
                if tf_path.is_symlink():
                    warnings.append(f"Skipped symlink Terraform file: {tf_path}")
                    continue
                try:
                    resolved_src = tf_path.resolve(strict=True)
                except OSError:
                    warnings.append(f"Skipped unreadable Terraform file: {tf_path}")
                    continue
                if not resolved_src.is_relative_to(root) or not resolved_src.is_file():
                    warnings.append(f"Rejected out-of-root Terraform file: {tf_path}")
                    continue
                rel_path = resolved_src.relative_to(root)
                dest = staged_root / rel_path
                if not dest.resolve(strict=False).is_relative_to(staged_root):
                    warnings.append(f"Rejected escaping staged Terraform path: {rel_path}")
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(resolved_src, dest)
                staged_count += 1

            if staged_count == 0:
                return AdapterResult(
                    engine=SourceEngine.CHECKOV,
                    warnings=warnings,
                    duration_ms=int((time.monotonic() - start) * 1000),
                    engine_version=version,
                )

            cmd = [
                binary,
                "--directory",
                str(staged_root),
                "--framework",
                "terraform",
                "--skip-download",
                "--output",
                "json",
                "--quiet",
                "--soft-fail",
            ]
            try:
                proc = subprocess.run(  # noqa: S603
                    cmd,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout_seconds,
                    cwd=staged_root,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise ScannerExecutionError(
                    f"Checkov timed out after {self._timeout_seconds}s."
                ) from exc
            except OSError as exc:
                raise ScannerExecutionError(f"Failed to execute Checkov: {exc}") from exc

            if proc.returncode not in (0, 1):
                stderr_preview = (proc.stderr or proc.stdout).strip()[:400]
                raise ScannerExecutionError(
                    f"Checkov exited with code {proc.returncode}: {stderr_preview}"
                )

            parsed_findings, parsed_warnings = self._parse_output(
                raw_json=proc.stdout,
                repo_root=root,
                staged_root=staged_root,
                scan_id=scan_id,
                timestamp=timestamp,
            )
            warnings.extend(parsed_warnings)
            # Deduplicate Checkov --directory per-caller module expansions deterministically
            # by (check_id, file_path, start_line, end_line), keeping the shortest canonical
            # resource symbol first (e.g., aws_s3_bucket.this over module.example.*).
            canonical_sorted = sorted(
                parsed_findings,
                key=lambda f: (
                    f.location.file_path,
                    f.location.start_line,
                    f.location.end_line,
                    f.engine_rule_id,
                    len(f.location.symbol_context or ""),
                    f.location.symbol_context or "",
                ),
            )
            seen_locs: set[tuple[str, str, int, int]] = set()
            for finding in canonical_sorted:
                loc_key = (
                    finding.engine_rule_id,
                    finding.location.file_path,
                    finding.location.start_line,
                    finding.location.end_line,
                )
                if loc_key in seen_locs:
                    continue
                seen_locs.add(loc_key)
                findings_by_fp.setdefault(finding.fingerprint, finding)

        duration_ms = int((time.monotonic() - start) * 1000)
        ordered = sorted(
            findings_by_fp.values(),
            key=lambda f: (f.location.file_path, f.location.start_line, f.sub_rule_id),
        )
        return AdapterResult(
            engine=SourceEngine.CHECKOV,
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
        scan_id: str,
        timestamp: datetime,
        staged_root: Path | None = None,
    ) -> tuple[list[Finding], list[str]]:
        if not raw_json.strip():
            return [], []
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ScannerExecutionError(f"Invalid JSON from Checkov: {exc}") from exc

        blocks: list[dict[str, Any]]
        if isinstance(payload, dict):
            blocks = [payload]
        elif isinstance(payload, list):
            blocks = [b for b in payload if isinstance(b, dict)]
        else:
            raise ScannerExecutionError("Unexpected Checkov JSON root type.")

        findings: list[Finding] = []
        warnings: list[str] = []

        for block in blocks:
            raw_results = block.get("results")
            results: dict[str, Any] = raw_results if isinstance(raw_results, dict) else {}
            failed = results.get("failed_checks", [])
            if not isinstance(failed, list):
                continue
            for item in failed:
                if not isinstance(item, dict):
                    continue
                finding = self._normalize_check(
                    item=item,
                    repo_root=repo_root,
                    staged_root=staged_root,
                    scan_id=scan_id,
                    timestamp=timestamp,
                    warnings=warnings,
                )
                if finding is not None:
                    findings.append(finding)

        return findings, warnings

    def _normalize_check(
        self,
        *,
        item: dict[str, Any],
        repo_root: Path,
        scan_id: str,
        timestamp: datetime,
        warnings: list[str],
        staged_root: Path | None = None,
    ) -> Finding | None:
        raw_abs = item.get("file_abs_path") or item.get("file_path")
        if not isinstance(raw_abs, str):
            return None

        cleaned = raw_abs.lstrip("/") if not Path(raw_abs).is_absolute() else raw_abs
        candidate = Path(cleaned)

        if staged_root is not None:
            if not candidate.is_absolute():
                candidate = staged_root / candidate
            try:
                resolved_staged = candidate.resolve(strict=True)
            except OSError:
                warnings.append(f"Skipped unreadable Checkov path: {raw_abs}")
                return None
            if not resolved_staged.is_relative_to(staged_root):
                warnings.append(f"Rejected out-of-root Checkov path: {raw_abs}")
                return None
            rel_path = resolved_staged.relative_to(staged_root)
            original_candidate = repo_root / rel_path
            if original_candidate.is_symlink():
                warnings.append(f"Rejected symlink Checkov path: {rel_path}")
                return None
            try:
                resolved = original_candidate.resolve(strict=True)
            except OSError:
                warnings.append(f"Skipped unreadable Checkov path: {raw_abs}")
                return None
        else:
            if not candidate.is_absolute():
                candidate = repo_root / candidate
            try:
                resolved = candidate.resolve(strict=True)
            except OSError:
                warnings.append(f"Skipped unreadable Checkov path: {raw_abs}")
                return None

        if not resolved.is_relative_to(repo_root):
            warnings.append(f"Rejected out-of-root Checkov path: {raw_abs}")
            return None

        rel_posix = resolved.relative_to(repo_root).as_posix()
        check_id = str(item.get("check_id", "UNKNOWN")).strip()
        if (
            not self._include_example_checks
            and check_id.upper() in _EXAMPLE_HYGIENE_CHECKS
            and _is_example_path(rel_posix)
        ):
            return None
        check_name = str(item.get("check_name", f"Terraform check {check_id} failed")).strip()
        resource_name = str(item.get("resource", "")).strip() or None

        line_range = item.get("file_line_range")
        if isinstance(line_range, list) and len(line_range) >= 2:
            start_line = max(1, int(line_range[0]))
            end_line = max(start_line, int(line_range[1]))
        else:
            start_line = 1
            end_line = 1

        snippet = _format_code_block(item.get("code_block")) or (resource_name or check_id)
        sub_rule_id = f"PW004-TF-{check_id}"
        guideline = item.get("guideline")
        remediation = (
            f"Harden Terraform resource `{resource_name}` to satisfy {check_id}."
            if resource_name
            else f"Harden the flagged Terraform configuration to satisfy {check_id}."
        )
        if isinstance(guideline, str) and guideline.startswith("https://"):
            remediation = f"{remediation} Reference: {guideline}"

        fingerprint = compute_fingerprint(
            rule_id="PW004",
            sub_rule_id=sub_rule_id,
            file_path=rel_posix,
            symbol_context=resource_name,
            line_text=snippet,
        )

        return Finding(
            finding_id=make_finding_id(fingerprint),
            fingerprint=fingerprint,
            rule_id="PW004",
            sub_rule_id=sub_rule_id,
            source_engine=SourceEngine.CHECKOV,
            engine_rule_id=check_id,
            title=check_name,
            category=Category.IAC_SECURITY,
            severity=_severity_for_check(check_id, item.get("severity")),
            confidence=Confidence.HIGH,
            location=Location(
                file_path=rel_posix,
                start_line=start_line,
                end_line=end_line,
                symbol_context=resource_name,
            ),
            evidence=redact_evidence(
                Evidence(snippet=snippet, sink_type="terraform_iac"),
            ),
            explanation=f"Checkov rule {check_id} flagged `{resource_name or rel_posix}`: "
            f"{check_name}.",
            potential_impact=(
                "Misconfigured cloud storage or overly permissive IAM policies can expose "
                "stored data or widen unauthorized access."
            ),
            suggested_remediation=remediation,
            legal_mappings=(),  # Attached strictly by Phase 2 DPDP rule catalogue.
            applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
            technical_verification_status=TechnicalVerificationStatus.PATTERN_CONFIRMED,
            scan_metadata=ScanMetadata(
                scan_id=scan_id,
                timestamp_utc=timestamp,
                scanner_version=__version__,
                catalogue_version=None,
            ),
        )
