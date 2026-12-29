"""Typer CLI entrypoint for PrivWard."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from privward import __version__
from privward.ai.engine import RemediationError, propose_remediation
from privward.ai.prompts import ContextExtractionError
from privward.ai.provider import ProviderError, create_provider
from privward.core.discovery import DiscoveryError
from privward.core.orchestrator import ScanReport, exceeds_threshold, run_scan
from privward.findings.models import Finding, Severity
from privward.reporting.json_reporter import render_json
from privward.reporting.markdown_reporter import render_markdown
from privward.reporting.sarif_reporter import render_sarif
from privward.reporting.terminal import render_terminal
from privward.rules.catalogue import CatalogueError, load_catalogue
from privward.scanners.sast_adapter import ScannerExecutionError
from privward.validation.patch_validator import ValidationStatus, validate_patch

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


def _find_in_report(report_file: Path, finding_id: str) -> Finding:
    report = ScanReport.model_validate_json(report_file.read_text(encoding="utf-8"))
    for finding in report.findings:
        if finding.finding_id == finding_id:
            return finding
    raise LookupError(f"Finding ID {finding_id!r} not found in {report_file}")


@app.command()
def remediate(
    report_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
            resolve_path=True,
            help="Path to JSON ScanReport generated by `privward scan --format json`.",
        ),
    ],
    finding_id: Annotated[
        str,
        typer.Argument(help="Finding ID (pw_f_...) from the scan report."),
    ],
    repo: Annotated[
        Path,
        typer.Option("--repo", help="Target repository root path."),
    ] = Path("."),
    provider_name: Annotated[
        str | None,
        typer.Option("--provider", help="LLM provider: openai, anthropic, or gemini."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Optional model name override for the provider."),
    ] = None,
    confirm_send: Annotated[
        bool,
        typer.Option(
            "--confirm-send",
            help="Explicitly allow sending the minimal redacted snippet to the LLM provider.",
        ),
    ] = False,
    patch_file: Annotated[
        Path | None,
        typer.Option(
            "--patch-file",
            help="Validate a local unified diff offline (no LLM call).",
        ),
    ] = None,
    run_validate: Annotated[
        bool,
        typer.Option(
            "--validate",
            help="Apply proposed patch in a disposable temp copy and rescan.",
        ),
    ] = False,
    rules_dir: Annotated[
        Path | None,
        typer.Option("--rules-dir", help="Override Opengrep rules directory for rescan."),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Output format (terminal or json)."),
    ] = OutputFormat.TERMINAL,
) -> None:
    """Propose (dry-run by default) and/or validate a fix for one finding. Never auto-merges."""
    try:
        finding = _find_in_report(report_file, finding_id)
    except (OSError, ValueError, LookupError) as exc:
        err_console.print(f"[red]Remediation error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    # Offline diff-validation path (no LLM API call required).
    if patch_file is not None:
        try:
            diff_text = patch_file.read_text(encoding="utf-8")
            val_report = validate_patch(
                repo_root=repo,
                finding=finding,
                diff_text=diff_text,
                rules_dir=rules_dir,
            )
        except (OSError, DiscoveryError, ScannerExecutionError) as exc:
            err_console.print(f"[red]Validation error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

        if output_format == OutputFormat.JSON:
            typer.echo(val_report.model_dump_json(indent=2))
        else:
            console.print(
                f"[bold]Validation status:[/bold] {val_report.status.value}\n"
                f"[bold]Reason:[/bold] {val_report.reason}\n"
                f"[bold]Syntax:[/bold] {val_report.syntax_check_status} | "
                f"[bold]Tests:[/bold] {val_report.tests_status}\n"
                f"[bold]Before/After findings:[/bold] {val_report.before_findings_count} -> "
                f"{val_report.after_findings_count}\n"
                "[dim]Human review required — original repository was NOT modified.[/dim]"
            )
        if val_report.status != ValidationStatus.VERIFIED_RESOLVED:
            raise typer.Exit(code=1)
        return

    try:
        provider = (
            create_provider(provider_name, model=model)
            if (confirm_send and provider_name)
            else None
        )
        result = propose_remediation(
            repo_root=repo,
            finding=finding,
            provider=provider,
            confirm_send=confirm_send,
        )
    except (ContextExtractionError, ProviderError, RemediationError) as exc:
        err_console.print(f"[red]Remediation error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    val_out = None
    if run_validate and result.proposal is not None:
        try:
            val_out = validate_patch(
                repo_root=repo,
                finding=finding,
                diff_text=result.proposal.unified_diff,
                rules_dir=rules_dir,
            )
        except (DiscoveryError, ScannerExecutionError) as exc:
            err_console.print(f"[red]Validation error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    if output_format == OutputFormat.JSON:
        payload = result.model_dump(mode="json")
        if val_out is not None:
            payload["validation"] = val_out.model_dump(mode="json")
        import json

        typer.echo(json.dumps(payload, indent=2))
        return

    console.print(f"[bold]Status:[/bold] {result.status} ({result.finding_id})")
    if result.context.injection_warning:
        console.print(
            "[yellow]Warning:[/yellow] Source snippet contains prompt-injection-like text."
        )
    if result.status == "dry_run":
        console.print(
            "[dim]Dry-run only — nothing was sent externally. Re-run with --provider <name> "
            "--confirm-send to send this redacted snippet:[/dim]\n"
        )
        console.print(result.prompt_preview.user_prompt, markup=False)
    elif result.proposal is not None:
        console.print(f"\n[bold]Explanation:[/bold] {result.proposal.vulnerability_explanation}")
        console.print(f"[bold]Why appropriate:[/bold] {result.proposal.why_fix_is_appropriate}")
        console.print(f"\n[bold]Proposed diff:[/bold]\n{result.proposal.unified_diff}")
        if val_out is not None:
            console.print(
                f"\n[bold]Validation:[/bold] {val_out.status.value} — {val_out.reason} "
                f"(before={val_out.before_findings_count}, after={val_out.after_findings_count}, "
                f"syntax={val_out.syntax_check_status}, tests={val_out.tests_status})"
            )
    console.print(f"\n[dim]{result.disclaimer}[/dim]")


if __name__ == "__main__":
    app()
