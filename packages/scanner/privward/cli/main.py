"""Typer CLI entrypoint for PrivWard."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from privward import __version__
from privward.core.discovery import DiscoveryError
from privward.core.orchestrator import exceeds_threshold, run_scan
from privward.findings.models import Severity
from privward.reporting.json_reporter import render_json
from privward.reporting.terminal import render_terminal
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
console = Console()
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


@app.command()
def version() -> None:
    """Print the installed PrivWard CLI version."""
    console.print(f"privward {__version__}")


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
        typer.Option("--output", "-o", help="Optional path to write JSON report output."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit with code 1 if findings meet/exceed this severity."),
    ] = None,
    rules_dir: Annotated[
        Path | None,
        typer.Option("--rules-dir", help="Override directory containing Opengrep YAML rules."),
    ] = None,
) -> None:
    """Scan a repository with Opengrep (PW001-PW003), Checkov (PW004), and Gitleaks (PW005)."""
    try:
        report = run_scan(path, rules_dir=rules_dir)
    except (DiscoveryError, ScannerExecutionError, FileNotFoundError) as exc:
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
        if output_file is not None:
            output_file.write_text(rendered + "\n", encoding="utf-8")
            console.print(f"Wrote JSON report to {output_file}")
        else:
            typer.echo(rendered)
    else:
        render_terminal(report, console)
        if output_file is not None:
            output_file.write_text(render_json(report) + "\n", encoding="utf-8")
            console.print(f"Wrote JSON report to {output_file}")

    if exceeds_threshold(report.findings, fail_on):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
