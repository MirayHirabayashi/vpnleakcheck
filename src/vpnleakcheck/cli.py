"""Command-line interface: the Typer app behind the `vpnleakcheck` command."""

import sys
import traceback
from datetime import UTC, datetime
from importlib.metadata import version
from typing import Annotated

import typer
from rich.console import Console

from vpnleakcheck.config import load_user_endpoints, load_user_providers
from vpnleakcheck.json_output import to_json
from vpnleakcheck.report import render_report
from vpnleakcheck.run import DEFAULT_TIMEOUT, run
from vpnleakcheck.verdict import Verdict

app = typer.Typer(add_completion=False)

# What the process leaves behind for scripts (`echo $?`).
EXIT_CODES = {
    Verdict.PROTECTED: 0,
    Verdict.LEAKING: 1,
    Verdict.NOT_PROTECTED: 1,
    Verdict.UNCERTAIN: 2,
    Verdict.LOG_IN_FIRST: 2,  # can't judge yet
}
ERROR_EXIT = 3  # usage or internal error: no verdict was reached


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
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Print the results as JSON."),
    ] = False,
) -> None:
    """Check whether your VPN is protecting you on the current network."""
    providers, providers_warning = load_user_providers()
    endpoints, endpoints_warning = load_user_endpoints()
    for warning in (providers_warning, endpoints_warning):
        if warning:
            # stderr, so --json output stays valid JSON.
            typer.echo(f"Warning: {warning}", err=True)

    if as_json:
        # No spinner and no Rich: stdout holds the JSON and nothing else.
        outcome = run(timeout, providers, endpoints)
        typer.echo(
            to_json(
                outcome.results,
                outcome.verdict,
                outcome.resolvers,
                datetime.now(UTC),
            )
        )
    else:
        # Created here, not at import, so it writes to whatever stdout is
        # current (the test runner swaps it).
        console = Console()
        # The spinner disappears when the block ends. On a non-terminal (a
        # pipe, a test) Rich shows nothing.
        with console.status("Checking your connection..."):
            outcome = run(timeout, providers, endpoints)
        render_report(console, outcome.results, outcome.verdict, outcome.resolvers)
    raise typer.Exit(EXIT_CODES[outcome.verdict.verdict])


def entry() -> None:
    """The `vpnleakcheck` command: run the app and make every error exit 3.

    On its own, Typer exits 2 for a bad option and Python exits 1 for a crash,
    which a script would read as UNCERTAIN and LEAKING.
    """
    try:
        # standalone_mode=False: return the exit code and let errors reach us
        # instead of exiting inside Typer.
        code = app(standalone_mode=False)
    except Exception as error:
        # Usage errors know how to print themselves. Typer doesn't export their
        # class, so ask for the method rather than the type.
        show = getattr(error, "show", None)
        if callable(show):
            show()
        else:
            traceback.print_exc()
        sys.exit(ERROR_EXIT)
    sys.exit(code)
