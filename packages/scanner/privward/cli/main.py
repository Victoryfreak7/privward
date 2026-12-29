"""Typer CLI entrypoint for PrivWard."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from privward import __version__
from privward.core.discovery import DiscoveryError
from privward.core.orchestrator import exceeds_threshold, run_scan
from privward.findings.models import Severity
from privward.reporting.json_reporter import render_json
from privward.reporting.markdown_reporter import render_markdown
from privward.reporting.sarif_reporter import render_sarif
from privward.reporting.terminal import render_terminal
from privward.rules.catalogue import CatalogueError, load_catalogue
from privward.scanners.sast_adapter import ScannerExecutionError

app = typer.Typer(
    name="privward",
    help=(
        "PrivWard — privacy and security checks that developers can actually fix.\n\n"
        "Note: Engineering tool only; does not provide legal advice or certify DPDP compliance."
    ),
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(
    name="rules",
    help="Inspect the versioned DPDP engineering rule catalogue.",
    no_args_is_help=True,
)
app.add_typer(rules_app, name="rules")

console = Console()
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"


@app.command()
def version() -> None:
    """Print the installed PrivWard CLI version."""
    console.print(f"privward {__version__}")


@rules_app.command("list")
def list_rules(
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Output format."),
    ] = OutputFormat.TERMINAL,
    catalogue_path: Annotated[
        Path | None,
        typer.Option("--catalogue", help="Override path to DPDP catalogue.yaml."),
    ] = None,
) -> None:
    """List all entries in the active versioned DPDP engineering rule catalogue."""
    try:
        catalogue = load_catalogue(catalogue_path)
    except CatalogueError as exc:
        err_console.print(f"[red]Catalogue error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format == OutputFormat.JSON:
        typer.echo(catalogue.model_dump_json(indent=2))
        return

    table = Table(
        title=f"DPDP Engineering Rule Catalogue v{catalogue.catalogue_version}",
        show_header=True,
        header_style="bold",
    )
    table.add_column("DPDP ID", no_wrap=True)
    table.add_column("Rules", no_wrap=True)
    table.add_column("Section / Rule")
    table.add_column("Effective", no_wrap=True)
    table.add_column("Status")
    table.add_column("Certainty")

    for entry in catalogue.entries:
        sec_parts = [p for p in (entry.dpdp_act_section, entry.dpdp_rule) if p]
        table.add_row(
            entry.dpdp_rule_id,
            ",".join(entry.rule_ids) or "-",
            " / ".join(sec_parts) or "Not DPDP-specific",
            entry.effective_date.isoformat() if entry.effective_date else "-",
            entry.commencement_status.value,
            entry.legal_certainty_level.value,
        )
    console.print(table)
    console.print(
        "[dim]Engineering review references only; qualified Indian counsel review pending.[/dim]"
    )


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(
            exists=True,
            file_okay=False,
            dir_okay=True,
            readable=True,
            resolve_path=True,
            help="Target repository directory to scan.",
        ),
    ] = Path("."),
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Report output format."),
    ] = OutputFormat.TERMINAL,
    output_file: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Optional path to write report (uses --format; JSON when --format terminal).",
        ),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit with code 1 if findings meet/exceed this severity."),
    ] = None,
    rules_dir: Annotated[
        Path | None,
        typer.Option("--rules-dir", help="Override directory containing Opengrep YAML rules."),
    ] = None,
    catalogue_path: Annotated[
        Path | None,
        typer.Option("--catalogue", help="Override path to DPDP catalogue.yaml."),
    ] = None,
) -> None:
    """Scan a repository for PW001-PW006 and enrich findings with DPDP rule metadata."""
    try:
        report = run_scan(path, rules_dir=rules_dir, catalogue_path=catalogue_path)
    except (DiscoveryError, ScannerExecutionError, CatalogueError, FileNotFoundError) as exc:
        err_console.print(f"[red]Scan error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_file is not None:
        if output_file.is_dir():
            err_console.print(f"[red]Output path is a directory:[/red] {output_file}")
            raise typer.Exit(code=2)
        if not output_file.parent.exists():
            err_console.print(
                f"[red]Output parent directory does not exist:[/red] {output_file.parent}"
            )
            raise typer.Exit(code=2)

    if output_format == OutputFormat.JSON:
        rendered = render_json(report)
    elif output_format == OutputFormat.SARIF:
        rendered = render_sarif(report)
    elif output_format == OutputFormat.MARKDOWN:
        rendered = render_markdown(report)
    else:
        render_terminal(report, console)
        if output_file is not None:
            output_file.write_text(render_json(report) + "\n", encoding="utf-8")
            console.print(f"Wrote JSON report to {output_file}")
        rendered = ""

    if output_format != OutputFormat.TERMINAL:
        if output_file is not None:
            output_file.write_text(rendered + "\n", encoding="utf-8")
            console.print(f"Wrote {output_format.value.upper()} report to {output_file}")
        else:
            typer.echo(rendered)

    if exceeds_threshold(report.findings, fail_on):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
