"""SARIF 2.1.0 reporter compatible with GitHub Code Scanning.

Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
All finding snippets are already redacted before reaching this reporter.
"""

from __future__ import annotations

import json
from typing import Any

from privward.core.orchestrator import ScanReport
from privward.findings.models import Finding, Severity

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
MAX_SARIF_RESULTS = 1_000

_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _build_rule_help_markdown(finding: Finding) -> str:
    lines = [
        f"**{finding.title}**",
        "",
        finding.explanation,
        "",
        f"**Potential impact:** {finding.potential_impact}",
        "",
        f"**Suggested remediation:** {finding.suggested_remediation}",
    ]
    if finding.legal_mappings:
        lines.extend(["", "**DPDP Engineering References (review with counsel):**"])
        for mapping in finding.legal_mappings:
            sec = " / ".join(p for p in (mapping.act_section, mapping.dpdp_rule) if p)
            eff = mapping.effective_date.isoformat() if mapping.effective_date else "N/A"
            lines.append(
                f"- `{mapping.dpdp_rule_id}` ({sec or 'Not DPDP-specific'}, "
                f"effective `{eff}`, status `{mapping.commencement_status.value}`, "
                f"certainty `{mapping.legal_certainty.value}`): {mapping.official_reference}"
            )
    lines.extend(
        [
            "",
            f"*{finding.scan_metadata.scanner_version} — Engineering tool only; not legal advice.*",
        ]
    )
    return "\n".join(lines)


def _artifact_uri(file_path: str) -> str:
    """Normalize repository-relative path to a valid SARIF artifactLocation URI."""
    cleaned = file_path.replace("\\", "/").lstrip("/")
    return cleaned if cleaned else "."


def _build_driver_rules(findings: tuple[Finding, ...]) -> list[dict[str, Any]]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    for finding in findings:
        if finding.sub_rule_id in rules_by_id:
            continue
        help_uri = next(
            (m.official_url for m in finding.legal_mappings if m.official_url),
            None,
        )
        rule_obj: dict[str, Any] = {
            "id": finding.sub_rule_id,
            "name": finding.sub_rule_id.replace("-", ""),
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.explanation},
            "defaultConfiguration": {"level": _LEVEL_MAP[finding.severity]},
            "help": {
                "text": finding.suggested_remediation,
                "markdown": _build_rule_help_markdown(finding),
            },
            "properties": {
                "tags": [finding.rule_id, finding.category.value, "privward"],
                "privwardRuleId": finding.rule_id,
                "precision": finding.confidence.value,
            },
        }
        if help_uri:
            rule_obj["helpUri"] = help_uri
        rules_by_id[finding.sub_rule_id] = rule_obj
    return list(rules_by_id.values())


def _build_result(finding: Finding) -> dict[str, Any]:
    region: dict[str, Any] = {
        "startLine": finding.location.start_line,
        "endLine": finding.location.end_line,
        "snippet": {"text": finding.evidence.snippet},
    }
    if finding.location.start_column is not None:
        region["startColumn"] = finding.location.start_column
    if finding.location.end_column is not None:
        region["endColumn"] = finding.location.end_column

    return {
        "ruleId": finding.sub_rule_id,
        "level": _LEVEL_MAP[finding.severity],
        "message": {"text": f"[{finding.rule_id}] {finding.title} — {finding.explanation}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(finding.location.file_path)},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {
            "privwardFingerprint": finding.fingerprint,
        },
        "properties": {
            "findingId": finding.finding_id,
            "privwardRuleId": finding.rule_id,
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "category": finding.category.value,
            "applicabilityStatus": finding.applicability_status.value,
            "verificationStatus": finding.technical_verification_status.value,
            "evidenceRedacted": finding.evidence.redacted,
            "dpdpRuleIds": [m.dpdp_rule_id for m in finding.legal_mappings],
            "commencementStatuses": sorted(
                {m.commencement_status.value for m in finding.legal_mappings}
            ),
            "legalCertainties": sorted({m.legal_certainty.value for m in finding.legal_mappings}),
        },
    }


def build_sarif_dict(report: ScanReport, *, max_results: int = MAX_SARIF_RESULTS) -> dict[str, Any]:
    """Construct a SARIF 2.1.0 dictionary from ``report``."""
    active = tuple(f for f in report.findings if not f.suppressed)
    truncated = len(active) > max_results
    emitted = active[:max_results]

    run_props: dict[str, Any] = {
        "scanId": report.scan_id,
        "catalogueVersion": report.catalogue_version,
        "disclaimer": report.disclaimer,
        "truncated": truncated,
        "totalActiveFindings": len(active),
    }

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PrivWard",
                        "version": report.scanner_version,
                        "informationUri": "https://github.com/Victoryfreak7/privward",
                        "rules": _build_driver_rules(emitted),
                    }
                },
                "automationDetails": {"id": report.scan_id},
                "results": [_build_result(f) for f in emitted],
                "properties": run_props,
            }
        ],
    }


def render_sarif(report: ScanReport, *, max_results: int = MAX_SARIF_RESULTS) -> str:
    """Serialize ``report`` as formatted SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_dict(report, max_results=max_results), indent=2)
