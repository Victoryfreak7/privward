"""Human-friendly Rich terminal reporter for PrivWard scan results."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from privward.core.orchestrator import ScanReport
from privward.findings.models import Severity

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_terminal(report: ScanReport, console: Console) -> None:
    """Print a clean, information-dense summary and findings table to ``console``."""
    summary_lines = [
        f"[bold]Target:[/bold] {report.target_root}",
        f"[bold]Scan ID:[/bold] {report.scan_id}  |  "
        f"[bold]Duration:[/bold] {report.duration_ms} ms",
        f"[bold]Files scanned:[/bold] {report.files_scanned}  |  "
        f"[bold].privward.yaml:[/bold] {'found' if report.privacy_config_found else 'missing'}",
        f"[bold]Total findings:[/bold] {len(report.findings)}",
    ]
    if report.summary_by_severity:
        sev_str = ", ".join(f"{k}: {v}" for k, v in report.summary_by_severity.items())
        summary_lines.append(f"[bold]By severity:[/bold] {sev_str}")

    console.print(Panel("\n".join(summary_lines), title="PrivWard Scan Summary", expand=False))

    if not report.findings:
        console.print("[green]No findings detected by active rules.[/green]")
    else:
        table = Table(show_header=True, header_style="bold")
        table.add_column("Rule", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Conf.", no_wrap=True)
        table.add_column("Location")
        table.add_column("Title")
        table.add_column("Status", no_wrap=True)

        for finding in report.findings:
            style = _SEVERITY_STYLE[finding.severity]
            loc = f"{finding.location.file_path}:{finding.location.start_line}"
            table.add_row(
                finding.rule_id,
                f"[{style}]{finding.severity.value.upper()}[/{style}]",
                finding.confidence.value,
                loc,
                finding.title,
                finding.technical_verification_status.value,
            )
        console.print(table)

    if report.warnings:
        console.print(f"[yellow]Warnings ({len(report.warnings)}):[/yellow]")
        for warning in report.warnings[:10]:
            console.print(f"  - {warning}")

    console.print(f"\n[dim]{report.disclaimer}[/dim]")
