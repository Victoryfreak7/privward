"""Opengrep SAST adapter for PW001, PW002, and PW003 custom rules.

Design & security guarantees (ADR-001 + Threat Model T01-T04):
- Uses Opengrep v2.2+ with ``--taint-intrafile`` (no ``--metrics`` flag).
- Calls ``subprocess.run([exe, ...], shell=False, timeout=...)`` strictly.
- Passes only pre-validated file paths from ``core.discovery`` (batched under
  OS argument limits) so symlinks, binaries, and ignored files stay excluded.
- Verifies every reported path resolves strictly inside ``repo_root``.
- Redacts every snippet immediately via ``findings.redactor.redact_evidence``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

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

DEFAULT_SAST_TIMEOUT_SECONDS = 120
DEFAULT_FILE_BATCH_SIZE = 200
SUPPORTED_SAST_LANGUAGES: frozenset[FileLanguage] = frozenset(
    {FileLanguage.PYTHON, FileLanguage.JAVASCRIPT, FileLanguage.TYPESCRIPT}
)
_TEST_DIR_PARTS: frozenset[str] = frozenset({"tests", "__tests__", "test"})


def _is_test_path(rel_posix: str) -> bool:
    """Return True when a repo-relative path belongs to a unit/E2E test file."""
    path = Path(rel_posix)
    if any(part.lower() in _TEST_DIR_PARTS for part in path.parts[:-1]):
        return True
    name_lower = path.name.lower()
    return ".test." in name_lower or ".spec." in name_lower


class ScannerExecutionError(RuntimeError):
    """Raised when an underlying scanner binary is missing, fails, or emits bad JSON."""


@dataclass(slots=True)
class AdapterResult:
    """Normalized findings and operational metadata from a single engine run."""

    engine: SourceEngine
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    duration_ms: int = 0
    engine_version: str | None = None


class SastEngine(Protocol):
    """Protocol keeping SAST engine swappable (Opengrep default; Semgrep optional)."""

    def scan(
        self,
        *,
        repo_root: Path,
        files: list[DiscoveredFile],
        rules_dir: Path,
        scan_id: str,
    ) -> AdapterResult: ...


def _chunked(items: list[str], size: int) -> list[list[str]]:
    return [items[idx : idx + size] for idx in range(0, len(items), size)]


def _map_severity(raw_meta: dict[str, Any], engine_severity: str) -> Severity:
    meta_val = raw_meta.get("severity")
    if isinstance(meta_val, str):
        try:
            return Severity(meta_val.lower())
        except ValueError:
            pass
    fallback = {
        "ERROR": Severity.HIGH,
        "WARNING": Severity.MEDIUM,
        "INFO": Severity.LOW,
    }
    return fallback.get(engine_severity.upper(), Severity.MEDIUM)


def _map_confidence(raw_meta: dict[str, Any]) -> Confidence:
    val = raw_meta.get("confidence")
    if isinstance(val, str):
        try:
            return Confidence(val.lower())
        except ValueError:
            pass
    return Confidence.LOW


def _map_category(raw_meta: dict[str, Any]) -> Category:
    val = raw_meta.get("category")
    if isinstance(val, str):
        try:
            return Category(val.lower())
        except ValueError:
            pass
    return Category.PRIVACY


def _map_verification(raw_meta: dict[str, Any]) -> TechnicalVerificationStatus:
    val = raw_meta.get("verification_status")
    if isinstance(val, str):
        try:
            return TechnicalVerificationStatus(val.lower())
        except ValueError:
            pass
    return TechnicalVerificationStatus.UNVERIFIED_STATIC_MATCH


def _read_exact_line(file_path: Path, line_number: int) -> str:
    """Fallback snippet reader when engine output omits code lines."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if 1 <= line_number <= len(lines):
        return lines[line_number - 1].strip()
    return ""


class OpengrepAdapter:
    """Runs local Opengrep YAML rules against discovered source files."""

    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int = DEFAULT_SAST_TIMEOUT_SECONDS,
        batch_size: int = DEFAULT_FILE_BATCH_SIZE,
    ) -> None:
        self._executable = executable
        self._timeout_seconds = timeout_seconds
        self._batch_size = batch_size

    def _resolve_binary(self) -> str:
        if self._executable:
            resolved = shutil.which(self._executable) or (
                self._executable if Path(self._executable).is_file() else None
            )
            if resolved:
                return resolved
            raise ScannerExecutionError(f"Configured Opengrep binary not found: {self._executable}")
        found = shutil.which("opengrep")
        if not found:
            raise ScannerExecutionError(
                "Opengrep binary not found on PATH. Install Opengrep v2.2+ (see docs/ADR-001)."
            )
        return found

    def _get_version(self, binary: str) -> str | None:
        try:
            proc = subprocess.run(  # noqa: S603
                [binary, "--version"],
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
        rules_dir: Path,
        scan_id: str,
    ) -> AdapterResult:
        """Scan eligible Python/JS/TS files and return normalized redacted findings."""
        start = time.monotonic()
        root = repo_root.resolve(strict=True)
        resolved_rules = rules_dir.resolve(strict=True)

        targets = [
            str(item.absolute_path) for item in files if item.language in SUPPORTED_SAST_LANGUAGES
        ]
        if not targets:
            return AdapterResult(engine=SourceEngine.OPENGREP, duration_ms=0)

        binary = self._resolve_binary()
        version = self._get_version(binary)
        timestamp = datetime.now(UTC)

        findings_by_fp: dict[str, Finding] = {}
        warnings: list[str] = []

        for batch in _chunked(targets, self._batch_size):
            cmd = [
                binary,
                "scan",
                "--config",
                str(resolved_rules),
                "--taint-intrafile",
                "--no-git-ignore",
                "--json",
                "--quiet",
                *batch,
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
                    f"Opengrep timed out after {self._timeout_seconds}s."
                ) from exc
            except OSError as exc:
                raise ScannerExecutionError(f"Failed to execute Opengrep: {exc}") from exc

            # Opengrep returns 0 (clean/findings) or 1 (findings with exit); >1 signals failure.
            if proc.returncode not in (0, 1):
                stderr_preview = (proc.stderr or proc.stdout).strip()[:400]
                raise ScannerExecutionError(
                    f"Opengrep exited with code {proc.returncode}: {stderr_preview}"
                )

            batch_findings, batch_warnings = self._parse_output(
                raw_json=proc.stdout,
                repo_root=root,
                scan_id=scan_id,
                timestamp=timestamp,
            )
            warnings.extend(batch_warnings)
            for finding in batch_findings:
                findings_by_fp.setdefault(finding.fingerprint, finding)

        duration_ms = int((time.monotonic() - start) * 1000)
        ordered = sorted(
            findings_by_fp.values(),
            key=lambda f: (f.location.file_path, f.location.start_line, f.rule_id),
        )
        return AdapterResult(
            engine=SourceEngine.OPENGREP,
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
    ) -> tuple[list[Finding], list[str]]:
        if not raw_json.strip():
            return [], []
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ScannerExecutionError(f"Invalid JSON from Opengrep: {exc}") from exc

        if not isinstance(payload, dict):
            raise ScannerExecutionError("Unexpected Opengrep JSON root type.")

        warnings: list[str] = []
        for err in payload.get("errors", []):
            if isinstance(err, dict):
                warnings.append(str(err.get("message") or err.get("type") or "opengrep_warning"))

        findings: list[Finding] = []
        for item in payload.get("results", []):
            if not isinstance(item, dict):
                continue
            finding = self._normalize_result(
                item=item,
                repo_root=repo_root,
                scan_id=scan_id,
                timestamp=timestamp,
                warnings=warnings,
            )
            if finding is not None:
                findings.append(finding)

        return findings, warnings

    def _normalize_result(
        self,
        *,
        item: dict[str, Any],
        repo_root: Path,
        scan_id: str,
        timestamp: datetime,
        warnings: list[str],
    ) -> Finding | None:
        raw_path = item.get("path")
        if not isinstance(raw_path, str):
            return None

        candidate_path = Path(raw_path)
        if not candidate_path.is_absolute():
            candidate_path = repo_root / candidate_path
        try:
            resolved_path = candidate_path.resolve(strict=True)
        except OSError:
            warnings.append(f"Skipped unreadable finding path: {raw_path}")
            return None

        # Reject any path escaping the scanned repository root (Threat Model T02).
        if not resolved_path.is_relative_to(repo_root):
            warnings.append(f"Rejected out-of-root finding path: {raw_path}")
            return None

        rel_posix = resolved_path.relative_to(repo_root).as_posix()

        raw_extra = item.get("extra")
        extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}
        raw_meta = extra.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}

        pw_rule_id = str(meta.get("pw_rule_id", "")).strip()
        if not pw_rule_id:
            warnings.append(f"Skipped rule missing pw_rule_id metadata: {item.get('check_id')}")
            return None

        raw_start = item.get("start")
        start_info: dict[str, Any] = raw_start if isinstance(raw_start, dict) else {}
        raw_end = item.get("end")
        end_info: dict[str, Any] = raw_end if isinstance(raw_end, dict) else {}
        start_line = max(1, int(start_info.get("line", 1)))
        end_line = max(start_line, int(end_info.get("line", start_line)))
        start_col = start_info.get("col")
        end_col = end_info.get("col")

        raw_lines = str(extra.get("lines", "")).strip()
        if not raw_lines or raw_lines.lower() == "requires login":
            raw_lines = _read_exact_line(resolved_path, start_line)

        sub_rule_id = str(meta.get("pw_sub_rule_id", pw_rule_id))
        engine_rule_id = str(item.get("check_id", sub_rule_id))

        fingerprint = compute_fingerprint(
            rule_id=pw_rule_id,
            sub_rule_id=sub_rule_id,
            file_path=rel_posix,
            symbol_context=None,
            line_text=raw_lines,
        )

        raw_hints = meta.get("data_types_hint", [])
        data_hints = tuple(str(h) for h in raw_hints) if isinstance(raw_hints, list) else ()

        evidence = redact_evidence(
            Evidence(
                snippet=raw_lines,
                data_types_suspected=data_hints,
                sink_type=str(meta["sink_type"]) if meta.get("sink_type") else None,
            )
        )

        severity = _map_severity(meta, str(extra.get("severity", "WARNING")))
        confidence = _map_confidence(meta)
        explanation = str(extra.get("message", "Potential privacy issue detected."))
        if pw_rule_id == "PW002" and _is_test_path(rel_posix):
            severity = Severity.INFO
            confidence = Confidence.LOW
            explanation = f"{explanation} (test-file context: verify no real token/PII)"

        return Finding(
            finding_id=make_finding_id(fingerprint),
            fingerprint=fingerprint,
            rule_id=pw_rule_id,
            sub_rule_id=sub_rule_id,
            source_engine=SourceEngine.OPENGREP,
            engine_rule_id=engine_rule_id,
            title=str(meta.get("title", extra.get("message", pw_rule_id))),
            category=_map_category(meta),
            severity=severity,
            confidence=confidence,
            location=Location(
                file_path=rel_posix,
                start_line=start_line,
                end_line=end_line,
                start_column=(
                    int(start_col) if isinstance(start_col, int) and start_col >= 1 else None
                ),
                end_column=int(end_col) if isinstance(end_col, int) and end_col >= 1 else None,
            ),
            evidence=evidence,
            explanation=explanation,
            potential_impact=str(
                meta.get(
                    "potential_impact",
                    "May increase exposure of personal data; review data flow context.",
                )
            ),
            suggested_remediation=str(
                meta.get(
                    "suggested_remediation",
                    "Minimize or mask personal data before passing it to this sink.",
                )
            ),
            legal_mappings=(),  # Attached strictly by Phase 2 DPDP rule catalogue.
            applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
            technical_verification_status=_map_verification(meta),
            scan_metadata=ScanMetadata(
                scan_id=scan_id,
                timestamp_utc=timestamp,
                scanner_version=__version__,
                catalogue_version=None,
            ),
        )
