"""PW006 validator for repository-level privacy inventory (``.privward.yaml``).

Advisory checks only: missing or incomplete declarations in Git do NOT prove
that an application is legally non-compliant with the DPDP Act, 2023.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import yaml
from pydantic import ValidationError

from privward import __version__
from privward.core.config import PrivWardConfig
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
        confidence=Confidence.HIGH,
        location=Location(
            file_path=rel_path,
            start_line=1,
            end_line=1,
            symbol_context=symbol_context,
        ),
        evidence=Evidence(snippet=snippet, sink_type="privacy_inventory"),
        explanation=explanation,
        potential_impact=(
            "Incomplete inventory metadata makes it harder for teams to review data flows, "
            "retention windows, deletion coverage, and third-party processors."
        ),
        suggested_remediation=remediation,
        legal_mappings=(),  # Attached strictly by rules/dpdp catalogue enrichment.
        applicability_status=ApplicabilityStatus.POTENTIALLY_APPLICABLE,
        technical_verification_status=TechnicalVerificationStatus.PATTERN_CONFIRMED,
        scan_metadata=ScanMetadata(
            scan_id=scan_id,
            timestamp_utc=timestamp,
            scanner_version=__version__,
            catalogue_version=None,
        ),
    )


class Pw006Validator:
    """Validates ``.privward.yaml`` presence and completeness (PW006-01 to PW006-05)."""

    def validate(
        self,
        *,
        repo_root: Path,
        config_path: Path | None,
        scan_id: str,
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

        return AdapterResult(engine=SourceEngine.PRIVWARD_CONFIG, findings=findings)
