"""Command-line interface for AegisLM."""

from typing import Annotated

import typer

from aegislm import __version__

app = typer.Typer(
    add_completion=False,
    help="Early-stage security testing toolkit for LLM and RAG applications.",
)


def _version_callback(value: bool) -> None:
    """Print the package version and exit when --version is requested."""
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            help="Show the AegisLM version and exit.",
        ),
    ] = None,
) -> None:
    """Run AegisLM commands."""


@app.command()
def version() -> None:
    """Show the AegisLM version."""
    typer.echo(__version__)
