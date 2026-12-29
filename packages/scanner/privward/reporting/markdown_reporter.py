"""Markdown reporter for PR summaries and shareable engineering reports."""

from __future__ import annotations

from privward.core.orchestrator import ScanReport


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(report: ScanReport) -> str:
    """Render ``report`` as clean GitHub-Flavored Markdown (redacted evidence only)."""
    lines: list[str] = [
        "# PrivWard Scan Report",
        "",
        f"> **Disclaimer:** {report.disclaimer}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Target | `{report.target_root}` |",
        f"| Scan ID | `{report.scan_id}` |",
        f"| Timestamp (UTC) | `{report.timestamp_utc.isoformat()}` |",
        f"| Scanner Version | `{report.scanner_version}` |",
        f"| DPDP Catalogue | `{report.catalogue_version or 'none'}` |",
        f"| Duration | `{report.duration_ms} ms` |",
        f"| Files Scanned | `{report.files_scanned}` |",
        f"| `.privward.yaml` | `{'found' if report.privacy_config_found else 'missing'}` |",
        f"| Total Findings | `{len(report.findings)}` |",
        "",
    ]

    if report.summary_by_severity:
        lines.extend(
            [
                "### Findings by Severity",
                "",
                "| Severity | Count |",
                "|---|---|",
                *[f"| `{sev}` | {cnt} |" for sev, cnt in report.summary_by_severity.items()],
                "",
            ]
        )

    lines.extend(["## Findings", ""])

    if not report.findings:
        lines.append("No findings detected by active rules.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Rule | Severity | Conf. | Location | Title | Verification | DPDP Ref |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for finding in report.findings:
            loc = f"`{finding.location.file_path}:{finding.location.start_line}`"
            refs = ", ".join(m.dpdp_rule_id for m in finding.legal_mappings) or "-"
            lines.append(
                f"| `{finding.rule_id}` | `{finding.severity.value.upper()}` "
                f"| `{finding.confidence.value}` | {loc} | {_escape_cell(finding.title)} "
                f"| `{finding.technical_verification_status.value}` | `{refs}` |"
            )
        lines.append("")

        lines.extend(["### Detailed Evidence & Remediation", ""])
        for finding in report.findings:
            loc = f"{finding.location.file_path}:{finding.location.start_line}"
            lines.extend(
                [
                    f"#### `{finding.rule_id}` ({finding.sub_rule_id}) — {finding.title}",
                    "",
                    f"- **Location:** `{loc}` | **Severity:** `{finding.severity.value}` "
                    f"| **Confidence:** `{finding.confidence.value}` "
                    f"| **Finding ID:** `{finding.finding_id}`",
                    f"- **Applicability:** `{finding.applicability_status.value}` "
                    f"| **Status:** `{finding.technical_verification_status.value}`",
                    "",
                    "```text",
                    finding.evidence.snippet or "(no snippet captured)",
                    "```",
                    "",
                    f"**Explanation:** {finding.explanation}",
                    "",
                    f"**Suggested remediation:** {finding.suggested_remediation}",
                ]
            )
            if finding.legal_mappings:
                lines.append("")
                lines.append("**Regulatory Mapping (Engineering Reference — Not Legal Advice):**")
                for mapping in finding.legal_mappings:
                    sec = " / ".join(p for p in (mapping.act_section, mapping.dpdp_rule) if p)
                    eff = mapping.effective_date.isoformat() if mapping.effective_date else "N/A"
                    lines.append(
                        f"- `{mapping.dpdp_rule_id}`: {sec or 'Not DPDP-specific'} "
                        f"(effective `{eff}`, `{mapping.commencement_status.value}`, "
                        f"`{mapping.legal_certainty.value}`)"
                    )
            lines.append("")

    skipped = report.skipped
    lines.extend(
        [
            "## Scan Coverage & Safety Counters",
            "",
            f"- Symlinks skipped: `{skipped.symlinks}` | Non-regular: `{skipped.non_regular}` "
            f"| Ignored: `{skipped.ignored}` | Oversized: `{skipped.oversized}` "
            f"| Binary: `{skipped.binary}` | Limit reached: `{skipped.limit_reached}`",
            "",
        ]
    )

    if report.warnings:
        lines.extend(["## Warnings", ""])
        for warning in report.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
