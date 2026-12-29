"""Smoke tests for the PrivWard CLI."""

from __future__ import annotations

from typer.testing import CliRunner

from privward import __version__
from privward.cli.main import app

runner = CliRunner()


def test_help_displays_description_and_disclaimer() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "PrivWard" in result.stdout
    assert "does not provide legal advice" in result.stdout


def test_version_outputs_package_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"privward {__version__}"
