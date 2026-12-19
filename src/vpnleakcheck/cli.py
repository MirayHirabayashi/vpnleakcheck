"""Command-line interface: the Typer app behind the `vpnleakcheck` command."""

from importlib.metadata import version
from typing import Annotated

import typer
from rich.console import Console

from vpnleakcheck.report import render_report
from vpnleakcheck.run import DEFAULT_TIMEOUT, run

app = typer.Typer(add_completion=False)


def _print_version(value: bool) -> None:
    """Print the installed version and exit, if --version was given."""
    if value:
        typer.echo(f"vpnleakcheck {version('vpnleakcheck')}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    show_version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_print_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            min=0.5,
            help="Seconds each check or ownership lookup may take.",
        ),
    ] = DEFAULT_TIMEOUT,
) -> None:
    """Check whether your VPN is protecting you on the current network."""
    # Created here, not at import, so it writes to whatever stdout is current
    # (the test runner swaps it).
    console = Console()
    # The spinner disappears when the block ends. On a non-terminal (a pipe, a
    # test) Rich shows nothing.
    with console.status("Checking your connection..."):
        outcome = run(timeout)
    render_report(console, outcome.results, outcome.verdict, outcome.resolvers)
