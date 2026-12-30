"""Deterministic scan orchestrator tying discovery and engine adapters together."""

from __future__ import annotations

import time
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from privward import __version__
from privward.core.discovery import discover_repository
from privward.findings.models import Finding, Severity
from privward.rules.catalogue import enrich_findings, load_catalogue
from privward.scanners.checkov_adapter import CheckovAdapter
from privward.scanners.gitleaks_adapter import GitleaksAdapter
from privward.scanners.pw006_validator import Pw006Validator
from privward.scanners.sast_adapter import OpengrepAdapter

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class EngineSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    engine: str
    version: str | None = None
    duration_ms: int = 0
    findings_count: int = 0


class SkippedSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    symlinks: int = 0
    non_regular: int = 0
    ignored: int = 0
    oversized: int = 0
    binary: int = 0
    unreadable: int = 0
    limit_reached: bool = False


class ScanReport(BaseModel):
    """Top-level JSON-serializable report produced by ``privward scan``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_id: str
    target_root: str
    timestamp_utc: datetime
    scanner_version: str
    catalogue_version: str | None = None
    duration_ms: int = Field(ge=0)
    files_scanned: int = Field(ge=0)
    privacy_config_found: bool = False
    skipped: SkippedSummary
    engines: tuple[EngineSummary, ...]
    warnings: tuple[str, ...] = ()
    summary_by_severity: dict[str, int]
    summary_by_rule: dict[str, int]
    findings: tuple[Finding, ...]
    disclaimer: str = (
        "PrivWard is an engineering tool, not legal advice or a DPDP compliance certification."
    )


def default_rules_dir() -> Path:
    """Locate ``rules/semgrep`` relative to the workspace checkout layout."""
    # packages/scanner/privward/core/orchestrator.py -> repo_root/rules/semgrep
    repo_candidate = Path(__file__).resolve().parents[4] / "rules" / "semgrep"
    if repo_candidate.is_dir():
        return repo_candidate
    cwd_candidate = Path.cwd() / "rules" / "semgrep"
    return cwd_candidate


def exceeds_threshold(findings: tuple[Finding, ...], fail_on: Severity | None) -> bool:
    """Return True if any non-suppressed finding meets or exceeds ``fail_on``."""
    if fail_on is None:
        return False
    min_rank = SEVERITY_RANK[fail_on]
    return any(not f.suppressed and SEVERITY_RANK[f.severity] >= min_rank for f in findings)


def run_scan(
    target_path: Path,
    *,
    rules_dir: Path | None = None,
    catalogue_path: Path | None = None,
    sast_adapter: OpengrepAdapter | None = None,
    iac_adapter: CheckovAdapter | None = None,
    secret_adapter: GitleaksAdapter | None = None,
    config_validator: Pw006Validator | None = None,
) -> ScanReport:
    """Execute full deterministic scan across PW001-PW006 and enrich with DPDP rules."""
    start = time.monotonic()
    timestamp = datetime.now(UTC)
    scan_id = f"scan_{timestamp.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"

    discovery = discover_repository(target_path)
    resolved_rules = (rules_dir or default_rules_dir()).resolve(strict=True)
    catalogue = load_catalogue(catalogue_path)

    opengrep = sast_adapter or OpengrepAdapter()
    checkov = iac_adapter or CheckovAdapter()
    gitleaks = secret_adapter or GitleaksAdapter()
    pw006 = config_validator or Pw006Validator()

    results = [
        opengrep.scan(
            repo_root=discovery.root,
            files=discovery.files,
            rules_dir=resolved_rules,
            scan_id=scan_id,
        ),
        checkov.scan(
            repo_root=discovery.root,
            files=discovery.files,
            scan_id=scan_id,
        ),
        gitleaks.scan(
            repo_root=discovery.root,
            files=discovery.files,
            scan_id=scan_id,
        ),
        pw006.validate(
            repo_root=discovery.root,
            config_path=discovery.privacy_config_path,
            scan_id=scan_id,
            files=discovery.files,
        ),
    ]

    findings_by_fp: dict[str, Finding] = {}
    warnings: list[str] = []
    engine_summaries: list[EngineSummary] = []

    for res in results:
        warnings.extend(res.warnings)
        engine_summaries.append(
            EngineSummary(
                engine=res.engine.value,
                version=res.engine_version,
                duration_ms=res.duration_ms,
                findings_count=len(res.findings),
            )
        )
        for finding in res.findings:
            findings_by_fp.setdefault(finding.fingerprint, finding)

    raw_ordered = tuple(
        sorted(
            findings_by_fp.values(),
            key=lambda f: (
                -SEVERITY_RANK[f.severity],
                f.location.file_path,
                f.location.start_line,
                f.rule_id,
            ),
        )
    )
    ordered_findings = enrich_findings(raw_ordered, catalogue)

    sev_counts = Counter(f.severity.value for f in ordered_findings)
    rule_counts = Counter(f.rule_id for f in ordered_findings)
    total_ms = int((time.monotonic() - start) * 1000)

    return ScanReport(
        scan_id=scan_id,
        target_root=str(discovery.root),
        timestamp_utc=timestamp,
        scanner_version=__version__,
        catalogue_version=catalogue.catalogue_version,
        duration_ms=total_ms,
        files_scanned=len(discovery.files),
        privacy_config_found=discovery.privacy_config_path is not None,
        skipped=SkippedSummary(
            symlinks=discovery.skipped.symlinks,
            non_regular=discovery.skipped.non_regular,
            ignored=discovery.skipped.ignored,
            oversized=discovery.skipped.oversized,
            binary=discovery.skipped.binary,
            unreadable=discovery.skipped.unreadable,
            limit_reached=discovery.skipped.limit_reached,
        ),
        engines=tuple(engine_summaries),
        warnings=tuple(warnings),
        summary_by_severity=dict(sorted(sev_counts.items())),
        summary_by_rule=dict(sorted(rule_counts.items())),
        findings=ordered_findings,
    )
