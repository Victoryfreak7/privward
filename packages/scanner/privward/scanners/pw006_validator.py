"""PW006 validator for repository-level privacy inventory (``.privward.yaml``).

Advisory checks only: missing or incomplete declarations in Git do NOT prove
that an application is legally non-compliant with the DPDP Act, 2023.
"""

from __future__ import annotations

import json
import re
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pathspec import PathSpec
from pydantic import ValidationError

from privward import __version__
from privward.core.config import PrivWardConfig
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
from privward.scanners.sast_adapter import AdapterResult

_MAX_DRIFT_FILE_BYTES = 1_048_576  # 1 MiB safe cap for text/manifest parsing

# Canonical processor key -> known npm/PyPI package names (case-insensitive).
_KNOWN_ANALYTICS_SDKS: dict[str, tuple[str, ...]] = {
    "posthog": ("posthog-js", "posthog-node", "posthog"),
    "mixpanel": ("mixpanel-browser", "mixpanel"),
    "segment": (
        "@segment/analytics-next",
        "@segment/analytics-node",
        "analytics-node",
        "segment-analytics-python",
    ),
    "amplitude": (
        "@amplitude/analytics-browser",
        "@amplitude/analytics-node",
        "amplitude-js",
        "amplitude-analytics",
        "amplitude",
    ),
    "clevertap": ("clevertap-web-sdk", "clevertap"),
    "sentry": (
        "@sentry/nextjs",
        "@sentry/react",
        "@sentry/node",
        "@sentry/browser",
        "sentry-sdk",
        "sentry_sdk",
    ),
}

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]{0,180}?\s+from\s+)?|require\s*\(\s*|import\s*\(\s*)"""
    r"""["']([^"'\s]+)["']"""
)
_PY_IMPORT_RE = re.compile(
    r"""^\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\b""",
    re.MULTILINE,
)
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")

_PY_MODULE_TO_PROCESSOR: dict[str, tuple[str, str]] = {
    "posthog": ("posthog", "posthog"),
    "mixpanel": ("mixpanel", "mixpanel"),
    "sentry_sdk": ("sentry", "sentry-sdk"),
    "clevertap": ("clevertap", "clevertap"),
    "amplitude": ("amplitude", "amplitude"),
    "segment.analytics": ("segment", "segment-analytics-python"),
}


def _norm_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _make_pw006_finding(
    *,
    sub_rule_id: str,
    rel_path: str,
    title: str,
    severity: Severity,
    explanation: str,
    snippet: str,
    remediation: str,
    symbol_context: str | None,
    scan_id: str,
    timestamp: datetime,
    confidence: Confidence = Confidence.HIGH,
    applicability_status: ApplicabilityStatus = ApplicabilityStatus.POTENTIALLY_APPLICABLE,
    start_line: int = 1,
    sink_type: str = "privacy_inventory",
) -> Finding:
    fp = compute_fingerprint(
        rule_id="PW006",
        sub_rule_id=sub_rule_id,
        file_path=rel_path,
        symbol_context=symbol_context,
        line_text=f"{sub_rule_id}:{symbol_context or ''}",
    )
    return Finding(
        finding_id=make_finding_id(fp),
        fingerprint=fp,
        rule_id="PW006",
        sub_rule_id=sub_rule_id,
        source_engine=SourceEngine.PRIVWARD_CONFIG,
        engine_rule_id=sub_rule_id.lower(),
        title=title,
        category=Category.GOVERNANCE_CONFIG,
        severity=severity,
        confidence=confidence,
        location=Location(
            file_path=rel_path,
            start_line=start_line,
            end_line=start_line,
            symbol_context=symbol_context,
        ),
        evidence=Evidence(snippet=snippet, sink_type=sink_type),
        explanation=explanation,
        potential_impact=(
            "Incomplete inventory metadata makes it harder for teams to review data flows, "
            "retention windows, deletion coverage, and third-party processors."
        ),
        suggested_remediation=remediation,
        legal_mappings=(),  # Attached strictly by rules/dpdp catalogue enrichment.
        applicability_status=applicability_status,
        technical_verification_status=TechnicalVerificationStatus.PATTERN_CONFIRMED,
        scan_metadata=ScanMetadata(
            scan_id=scan_id,
            timestamp_utc=timestamp,
            scanner_version=__version__,
            catalogue_version=None,
        ),
    )


def _match_js_package(specifier: str) -> tuple[str, str] | None:
    norm = specifier.strip().lower()
    for proc_key, packages in _KNOWN_ANALYTICS_SDKS.items():
        for pkg in packages:
            if norm == pkg or norm.startswith(f"{pkg}/"):
                return proc_key, pkg
    return None


def _match_normalized_package(raw_name: str) -> tuple[str, str] | None:
    norm = _norm_pkg(raw_name)
    for proc_key, packages in _KNOWN_ANALYTICS_SDKS.items():
        for pkg in packages:
            if norm == _norm_pkg(pkg):
                return proc_key, pkg
    return None


def _line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _detect_sdk_hits_in_file(item: DiscoveredFile, root: Path) -> list[tuple[str, str, int]]:
    """Return ``(processor_key, matched_package, line_number)`` hits safely."""
    path = item.absolute_path
    if path.is_symlink():
        return []
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return []
    if not resolved.is_relative_to(root) or not resolved.is_file():
        return []
    if item.size_bytes > _MAX_DRIFT_FILE_BYTES:
        return []

    try:
        content = resolved.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    hits: list[tuple[str, str, int]] = []
    name_lower = resolved.name.lower()

    if item.language == FileLanguage.PYTHON:
        for match in _PY_IMPORT_RE.finditer(content):
            module_path = match.group(1).lower()
            top = module_path.split(".", 1)[0]
            if module_path == "segment.analytics" or module_path.startswith("segment.analytics."):
                proc_key, pkg = _PY_MODULE_TO_PROCESSOR["segment.analytics"]
                hits.append((proc_key, pkg, _line_number_for_offset(content, match.start())))
            elif top in _PY_MODULE_TO_PROCESSOR:
                proc_key, pkg = _PY_MODULE_TO_PROCESSOR[top]
                hits.append((proc_key, pkg, _line_number_for_offset(content, match.start())))
    elif item.language in (FileLanguage.JAVASCRIPT, FileLanguage.TYPESCRIPT):
        for match in _JS_IMPORT_RE.finditer(content):
            matched = _match_js_package(match.group(1))
            if matched is not None:
                ln = _line_number_for_offset(content, match.start())
                hits.append((matched[0], matched[1], ln))
    elif item.language == FileLanguage.JSON and name_lower == "package.json":
        try:
            data: Any = json.loads(content)
        except json.JSONDecodeError:
            return []
        if not isinstance(data, dict):
            return []
        for section in ("dependencies", "optionalDependencies", "peerDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for dep_name in sorted(deps):
                if not isinstance(dep_name, str):
                    continue
                matched = _match_normalized_package(dep_name)
                if matched is not None:
                    line_pos = content.find(f'"{dep_name}"')
                    ln = _line_number_for_offset(content, line_pos) if line_pos >= 0 else 1
                    hits.append((matched[0], matched[1], ln))
    elif name_lower == "pyproject.toml":
        try:
            toml_data: dict[str, Any] = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return []
        raw_deps: list[str] = []
        project = toml_data.get("project")
        if isinstance(project, dict) and isinstance(project.get("dependencies"), list):
            raw_deps.extend(d for d in project["dependencies"] if isinstance(d, str))
        tool = toml_data.get("tool")
        if isinstance(tool, dict):
            poetry = tool.get("poetry")
            if isinstance(poetry, dict) and isinstance(poetry.get("dependencies"), dict):
                raw_deps.extend(k for k in poetry["dependencies"] if isinstance(k, str))
        for dep in raw_deps:
            m = _PEP508_NAME_RE.match(dep)
            if not m:
                continue
            matched = _match_normalized_package(m.group(1))
            if matched is not None:
                line_pos = content.lower().find(m.group(1).lower())
                ln = _line_number_for_offset(content, line_pos) if line_pos >= 0 else 1
                hits.append((matched[0], matched[1], ln))

    return hits


def _declared_processors(cfg: PrivWardConfig) -> set[str]:
    declared: set[str] = set()
    for proc in cfg.third_party_processors:
        declared.add(_norm_pkg(proc.name))
        for pkg in proc.sdk_packages:
            declared.add(_norm_pkg(pkg))
    return declared


def _is_processor_declared(proc_key: str, matched_pkg: str, declared: set[str]) -> bool:
    candidates = {_norm_pkg(proc_key), _norm_pkg(matched_pkg)}
    candidates.update(_norm_pkg(p) for p in _KNOWN_ANALYTICS_SDKS.get(proc_key, ()))
    return any(c in declared for c in candidates)


def _check_sdk_drift(
    *,
    root: Path,
    cfg: PrivWardConfig,
    files: list[DiscoveredFile],
    scan_id: str,
    timestamp: datetime,
) -> list[Finding]:
    ignore_spec = (
        PathSpec.from_lines("gitignore", cfg.scanner_overrides.ignore_paths)
        if cfg.scanner_overrides.ignore_paths
        else None
    )
    declared = _declared_processors(cfg)
    detected: dict[str, list[tuple[str, str, int]]] = {}

    for item in sorted(files, key=lambda f: f.relative_path):
        if ignore_spec is not None and ignore_spec.match_file(item.relative_path):
            continue
        for proc_key, matched_pkg, line_no in _detect_sdk_hits_in_file(item, root):
            if _is_processor_declared(proc_key, matched_pkg, declared):
                continue
            detected.setdefault(proc_key, []).append((matched_pkg, item.relative_path, line_no))

    findings: list[Finding] = []
    for proc_key in sorted(detected):
        refs = detected[proc_key]
        first_pkg, first_rel, first_line = refs[0]
        sample_locs = ", ".join(f"{rel}:{ln}" for _, rel, ln in refs[:3])
        findings.append(
            _make_pw006_finding(
                sub_rule_id="PW006-06",
                rel_path=first_rel,
                start_line=first_line,
                title=f"Undeclared analytics/telemetry SDK in inventory: {proc_key}",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                applicability_status=ApplicabilityStatus.NEEDS_MANUAL_REVIEW,
                sink_type="code_to_inventory_drift",
                explanation=(
                    f"SDK package `{first_pkg}` (processor `{proc_key}`) is imported or listed "
                    f"in dependencies ({sample_locs}), but `{proc_key}` is not declared in "
                    "`.privward.yaml` `third_party_processors`. Advisory drift notice only: "
                    "importing an SDK does NOT prove personal data transmission or legal "
                    "non-compliance."
                ),
                snippet=f"undeclared sdk: {first_pkg} ({sample_locs})",
                remediation=(
                    f"Verify whether `{proc_key}` processes personal data. If active, add it to "
                    "`third_party_processors` in `.privward.yaml` with `sdk_packages` and "
                    "`dpa_signed` status; otherwise ignore unused paths in `scanner_overrides`."
                ),
                symbol_context=proc_key,
                scan_id=scan_id,
                timestamp=timestamp,
            )
        )
    return findings


class Pw006Validator:
    """Validates ``.privward.yaml`` presence, completeness, and SDK drift (PW006-01 to PW006-06)."""

    def validate(
        self,
        *,
        repo_root: Path,
        config_path: Path | None,
        scan_id: str,
        files: list[DiscoveredFile] | None = None,
    ) -> AdapterResult:
        """Emit advisory PW006 findings for missing or incomplete inventory files."""
        timestamp = datetime.now(UTC)
        root = repo_root.resolve(strict=True)

        if config_path is None:
            finding = _make_pw006_finding(
                sub_rule_id="PW006-01",
                rel_path=".",
                title="No .privward.yaml privacy inventory file found",
                severity=Severity.INFO,
                explanation=(
                    "No repository-level .privward.yaml manifest was found. This advisory note "
                    "does NOT prove legal non-compliance."
                ),
                snippet="missing: .privward.yaml",
                remediation=(
                    "Add .privward.yaml at the repo root declaring personal data categories, "
                    "purposes, storage, processors, retention, and deletion mechanisms "
                    "(or set processes_personal_data: false)."
                ),
                symbol_context=None,
                scan_id=scan_id,
                timestamp=timestamp,
            )
            return AdapterResult(engine=SourceEngine.PRIVWARD_CONFIG, findings=[finding])

        resolved = config_path.resolve(strict=True)
        if not resolved.is_relative_to(root):
            return AdapterResult(
                engine=SourceEngine.PRIVWARD_CONFIG,
                warnings=[f"Rejected out-of-root privacy config: {config_path}"],
            )
        rel_posix = resolved.relative_to(root).as_posix()

        try:
            raw_data = yaml.safe_load(resolved.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            finding = _make_pw006_finding(
                sub_rule_id="PW006-02",
                rel_path=rel_posix,
                title="Privacy inventory YAML could not be parsed",
                severity=Severity.LOW,
                explanation=f"Failed to safely parse {rel_posix}: {exc}",
                snippet=f"parse_error in {rel_posix}",
                remediation="Fix YAML syntax errors so PrivWard can validate your data inventory.",
                symbol_context=None,
                scan_id=scan_id,
                timestamp=timestamp,
            )
            return AdapterResult(engine=SourceEngine.PRIVWARD_CONFIG, findings=[finding])

        try:
            cfg = PrivWardConfig.model_validate(raw_data)
        except ValidationError as exc:
            first_err = exc.errors()[0] if exc.errors() else {"msg": str(exc)}
            err_loc = ".".join(str(p) for p in first_err.get("loc", ()))
            finding = _make_pw006_finding(
                sub_rule_id="PW006-02",
                rel_path=rel_posix,
                title="Privacy inventory failed schema validation",
                severity=Severity.LOW,
                explanation=(
                    f"{rel_posix} failed PrivWard schema validation at `{err_loc or 'root'}`: "
                    f"{first_err.get('msg', 'invalid schema')}."
                ),
                snippet=f"schema_error at {err_loc or 'root'}",
                remediation=(
                    "Update .privward.yaml to match schema_version '1.0' (see docs/RULE_CATALOGUE)."
                ),
                symbol_context=err_loc or None,
                scan_id=scan_id,
                timestamp=timestamp,
            )
            return AdapterResult(engine=SourceEngine.PRIVWARD_CONFIG, findings=[finding])

        # Clean opt-out for repos that do not process personal data (e.g., pure libraries).
        if not cfg.application.processes_personal_data:
            return AdapterResult(engine=SourceEngine.PRIVWARD_CONFIG, findings=[])

        findings: list[Finding] = []

        if not cfg.data_categories:
            findings.append(
                _make_pw006_finding(
                    sub_rule_id="PW006-03",
                    rel_path=rel_posix,
                    title="processes_personal_data is true but data_categories is empty",
                    severity=Severity.LOW,
                    explanation=(
                        f"{rel_posix} declares processes_personal_data: true without listing "
                        "any data_categories."
                    ),
                    snippet="data_categories: []",
                    remediation="Add at least one data_categories entry describing processed data.",
                    symbol_context="data_categories",
                    scan_id=scan_id,
                    timestamp=timestamp,
                )
            )

        for category in cfg.data_categories:
            missing_fields: list[str] = []
            if not (category.purpose and category.purpose.strip()):
                missing_fields.append("purpose")
            if not category.storage_locations:
                missing_fields.append("storage_locations")
            if category.retention_policy is None:
                missing_fields.append("retention_policy")
            if category.deletion_mechanism is None or category.deletion_mechanism.type == "unknown":
                missing_fields.append("deletion_mechanism")
            if not (category.business_owner and category.business_owner.strip()):
                missing_fields.append("business_owner")

            if missing_fields:
                joined = ", ".join(missing_fields)
                findings.append(
                    _make_pw006_finding(
                        sub_rule_id="PW006-04",
                        rel_path=rel_posix,
                        title=f"Incomplete data category metadata: {category.id}",
                        severity=Severity.LOW,
                        explanation=(
                            f"Data category `{category.id}` in {rel_posix} is missing: {joined}. "
                            "Missing documentation does not prove legal non-compliance."
                        ),
                        snippet=f"data_categories[{category.id}] missing: {joined}",
                        remediation=f"Populate {joined} for data category `{category.id}`.",
                        symbol_context=category.id,
                        scan_id=scan_id,
                        timestamp=timestamp,
                    )
                )

        for processor in cfg.third_party_processors:
            if processor.data_categories_shared and processor.dpa_signed != "yes":
                findings.append(
                    _make_pw006_finding(
                        sub_rule_id="PW006-05",
                        rel_path=rel_posix,
                        title=f"Third-party processor DPA status unconfirmed: {processor.name}",
                        severity=Severity.MEDIUM,
                        explanation=(
                            f"Processor `{processor.name}` receives shared data categories "
                            f"{list(processor.data_categories_shared)} while dpa_signed is "
                            f"`{processor.dpa_signed}`. Advisory check only — verify contracts."
                        ),
                        snippet=(
                            f"third_party_processors[{processor.name}] "
                            f"dpa_signed={processor.dpa_signed}"
                        ),
                        remediation=(
                            f"Confirm contractual safeguard terms (DPA) with `{processor.name}` "
                            "and update dpa_signed accordingly."
                        ),
                        symbol_context=processor.name,
                        scan_id=scan_id,
                        timestamp=timestamp,
                    )
                )

        if files:
            findings.extend(
                _check_sdk_drift(
                    root=root,
                    cfg=cfg,
                    files=files,
                    scan_id=scan_id,
                    timestamp=timestamp,
                )
            )

        return AdapterResult(engine=SourceEngine.PRIVWARD_CONFIG, findings=findings)
