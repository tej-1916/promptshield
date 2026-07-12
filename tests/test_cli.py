"""CLI tests."""

from typer.testing import CliRunner

from promptshield import __version__
from promptshield.cli import app

runner = CliRunner()


def test_help_succeeds() -> None:
    """The root help command succeeds."""
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "PromptShield" in result.output
    assert "version" in result.output


def test_version_command_succeeds() -> None:
    """The version subcommand prints the package version."""
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_version_option_succeeds() -> None:
    """The global --version option prints the package version."""
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_invalid_command_fails_cleanly() -> None:
    """Invalid commands fail without a traceback."""
    result = runner.invoke(app, ["does-not-exist"])

    assert result.exit_code != 0
    assert "No such command" in result.output
    assert "Traceback" not in result.output


def test_module_entry_point_imports_app() -> None:
    """The Python module entry point exposes the Typer application."""
    from promptshield.__main__ import app as module_app

    assert module_app is app
