"""Command-line interface: the Typer app behind the `vpnleakcheck` command."""

import sqlite3
import sys
import traceback
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from importlib.metadata import version
from time import sleep
from typing import Annotated, NoReturn

import typer
from rich.console import Console

from vpnleakcheck.baseline import (
    DEFAULT_NAME,
    Baseline,
    Refused,
    baselines_path,
    check_name,
    clear_baseline,
    fingerprint,
    load_baselines,
    read_baselines,
    save_baseline,
)
from vpnleakcheck.checks.network import get_network_name
from vpnleakcheck.checks.ownership import Providers
from vpnleakcheck.config import load_user_endpoints, load_user_providers
from vpnleakcheck.endpoints import Endpoints
from vpnleakcheck.history import clear_history, history_path, read_runs, record_run
from vpnleakcheck.history_export import to_export_csv, to_export_json
from vpnleakcheck.json_output import to_json
from vpnleakcheck.killswitch import Outcome, judge, vpn_identity
from vpnleakcheck.killswitch_poll import ROUNDS, wait_for_vpn, watch_disconnected
from vpnleakcheck.report import (
    render_baseline,
    render_history,
    render_killswitch,
    render_report,
    render_watch_line,
)
from vpnleakcheck.run import DEFAULT_TIMEOUT, RunResult, run
from vpnleakcheck.sanitize import clean
from vpnleakcheck.verdict import Verdict
from vpnleakcheck.watch import ChangeTracker, OwnerCache, state_of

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
KILLSWITCH_EXIT_CODES = {Outcome.PASS: 0, Outcome.FAIL: 1, Outcome.INCONCLUSIVE: 2}


def _print_version(value: bool) -> None:
    """Print the installed version and exit, if --version was given."""
    if value:
        typer.echo(f"vpnleakcheck {version('vpnleakcheck')}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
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
    label: Annotated[
        str | None,
        typer.Option("--label", help="Your name for this place, kept in history."),
    ] = None,
) -> None:
    """Check whether your VPN is protecting you on the current network."""
    if ctx.invoked_subcommand is not None:
        # This runs before every subcommand, so step aside. Refuse options
        # that would otherwise be silently ignored.
        if as_json or timeout != DEFAULT_TIMEOUT:
            raise typer.BadParameter(
                f"Put options after the command: {ctx.invoked_subcommand} --timeout N"
            )
        if label is not None:
            raise typer.BadParameter("--label only applies to a normal run.")
        return

    providers, endpoints = _load_settings()
    baselines, warning = read_baselines()
    if warning:
        typer.echo(f"Warning: {warning}", err=True)
    now = datetime.now(UTC)
    if as_json:
        # No spinner and no Rich: stdout holds the JSON and nothing else.
        outcome = run(timeout, providers, endpoints, baselines)
        typer.echo(to_json(outcome.results, outcome.verdict, outcome.resolvers, now))
    else:
        # Created here, not at import, so it writes to whatever stdout is
        # current (the test runner swaps it).
        console = Console()
        outcome = _run_with_spinner(console, timeout, providers, endpoints, baselines)
        render_report(
            console,
            outcome.results,
            outcome.verdict,
            outcome.resolvers,
            # A broken file isn't "nothing saved": the warning covers that.
            suggest_baseline=not baselines and warning is None,
        )
    # After the output, so a slow or broken database never holds it back.
    _record(outcome, now, (label or "").strip() or None)
    raise typer.Exit(EXIT_CODES[outcome.verdict.verdict])


@app.command("baseline")
def baseline_command(
    name: Annotated[
        str | None,
        typer.Option("--name", help=f"Which baseline (default: {DEFAULT_NAME})."),
    ] = None,
    show: Annotated[
        bool, typer.Option("--show", help="Print saved baselines.")
    ] = False,
    clear: Annotated[bool, typer.Option("--clear", help="Delete a baseline.")] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Save even if a VPN seems to be on.")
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
    """Save your real network to compare against later. Run with the VPN off."""
    if show and clear:
        raise typer.BadParameter("Use --show or --clear, not both.")
    if name is not None:
        try:
            check_name(name)
        except ValueError as error:
            raise typer.BadParameter(str(error)) from None

    try:
        if show:
            _show_baselines(name)
        elif clear:
            _clear(name or DEFAULT_NAME)
        else:
            _save(name or DEFAULT_NAME, timeout, force)
    except Refused as error:
        _fail(str(error))
    except (OSError, ValueError) as error:
        _fail(f"can't use {baselines_path()}: {error}")


class ExportFormat(StrEnum):
    CSV = "csv"
    JSON = "json"


@app.command("history")
def history_command(
    last: Annotated[
        int | None,
        typer.Option("--last", min=1, help="Only the newest N runs."),
    ] = None,
    export: Annotated[
        ExportFormat | None,
        typer.Option("--export", help="Print the runs as CSV or JSON."),
    ] = None,
    clear: Annotated[bool, typer.Option("--clear", help="Delete all runs.")] = False,
) -> None:
    """List past runs, newest first."""
    if clear and (export is not None or last is not None):
        raise typer.BadParameter("--clear deletes everything: use it on its own.")

    try:
        if clear:
            count = clear_history()
            typer.echo(f"Deleted {count} run{'' if count == 1 else 's'}.")
            return
        runs = read_runs(last)
    except (OSError, sqlite3.Error, ValueError) as error:
        _fail(f"can't use {history_path()}: {error}")

    match export:
        case ExportFormat.CSV:
            typer.echo(to_export_csv(runs), nl=False)
        case ExportFormat.JSON:
            typer.echo(to_export_json(runs))
        case None:
            render_history(Console(), runs)


@app.command("killswitch")
def killswitch_command(
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.5, help="Seconds each request may take."),
    ] = DEFAULT_TIMEOUT,
) -> None:
    """Test whether traffic is blocked when your VPN disconnects."""
    providers, endpoints = _load_settings()
    baselines, warning = read_baselines()
    if warning:
        typer.echo(f"Warning: {warning}", err=True)
    console = Console()
    outcome = _run_with_spinner(console, timeout, providers, endpoints, baselines)
    try:
        vpn = vpn_identity(outcome.results, baselines, providers)
    except Refused as error:
        _fail(str(error))
    typer.echo(f"Recorded your VPN's address: {clean(', '.join(vpn.addresses))}")

    try:
        _pause("Now disconnect your VPN, then press Enter")
    except typer.Abort:  # Ctrl-C, or no input to read
        typer.echo("Test cancelled. Check that your VPN is connected.")
        raise typer.Exit(ERROR_EXIT) from None
    with console.status(f"Watching for {ROUNDS} seconds..."):
        polls = watch_disconnected(vpn, endpoints, timeout)

    # Whatever was seen, the user must not be left with the VPN off.
    came_back = False
    try:
        _pause("Now reconnect your VPN, then press Enter")
        with console.status("Waiting for your VPN..."):
            came_back = wait_for_vpn(vpn, endpoints, timeout)
    except typer.Abort:
        typer.echo()
    if came_back:
        typer.echo("Your VPN is back.")
    else:
        typer.echo("Warning: your VPN's address hasn't come back. Check your VPN.")

    result = judge(vpn, polls, came_back=came_back)
    render_killswitch(console, result)
    raise typer.Exit(KILLSWITCH_EXIT_CODES[result.outcome])


def _pause(message: str) -> None:
    typer.prompt(message, default="", show_default=False, prompt_suffix=" ")


@app.command("watch")
def watch_command(
    interval: Annotated[
        float,
        typer.Option("--interval", min=10, help="Seconds to wait between rounds."),
    ] = 30,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            min=0.5,
            help="Seconds each check or ownership lookup may take.",
        ),
    ] = DEFAULT_TIMEOUT,
) -> None:
    """Keep checking, and speak up only when something changes."""
    providers, endpoints = _load_settings()
    baselines, warning = read_baselines()
    if warning:
        typer.echo(f"Warning: {warning}", err=True)
    console = Console()
    cache, tracker = OwnerCache(), ChangeTracker()
    typer.echo(f"Checking every {interval:g} s. Press Ctrl-C to stop.")

    first = True
    try:
        while True:
            outcome = run(timeout, providers, endpoints, baselines, cache.lookup)
            if tracker.update(state_of(outcome.verdict)):
                now = datetime.now(UTC)
                if not first:
                    console.bell()  # silent when the output isn't a terminal
                render_watch_line(
                    console, now.astimezone(), outcome.results, outcome.verdict
                )
                _record(outcome, now, None)
                first = False
            sleep(interval)
    except KeyboardInterrupt:  # how a watch is meant to end
        typer.echo("Stopped.")


def _record(outcome: RunResult, when: datetime, label: str | None) -> None:
    """Add the run to history. A failure warns and changes nothing else."""
    try:
        record_run(
            outcome.results,
            outcome.verdict,
            when,
            network=get_network_name(),
            label=label,
        )
    except (OSError, sqlite3.Error, ValueError) as error:
        message = clean(str(error), limit=200)
        # stderr, so --json output stays valid JSON.
        typer.echo(f"Warning: not saved to history: {message}", err=True)


def _save(name: str, timeout: float, force: bool) -> None:
    """Check the network, show what was found and save it if the user agrees."""
    # Read first: a broken file should fail now, not after the questions.
    exists = name in load_baselines()
    providers, endpoints = _load_settings()
    console = Console()
    outcome = _run_with_spinner(console, timeout, providers, endpoints)
    found = fingerprint(outcome.results, datetime.now().date(), force=force)

    render_baseline(console, name, found)
    action = "Replace the existing" if exists else "Save this as"
    try:
        agreed = typer.confirm(f"{action} '{name}'? Only if this is your own network")
    except typer.Abort:  # Ctrl-C, or no input to read
        agreed = False
    if not agreed:
        typer.echo("Nothing saved.")
        raise typer.Exit(ERROR_EXIT)
    save_baseline(name, found)
    typer.echo(f"Saved '{name}'.")


def _show_baselines(name: str | None) -> None:
    """Print one baseline, or all of them."""
    baselines = load_baselines()
    if name is not None:
        if name not in baselines:
            _fail(f"no baseline named '{name}'")
        baselines = {name: baselines[name]}
    if not baselines:
        typer.echo("No baselines saved.")
    console = Console()
    for key, saved in baselines.items():
        render_baseline(console, key, saved)


def _clear(name: str) -> None:
    if not clear_baseline(name):
        _fail(f"no baseline named '{name}'")
    typer.echo(f"Deleted '{name}'.")


def _fail(message: str) -> NoReturn:
    """Print an error and exit 3."""
    typer.echo(f"Error: {clean(message, limit=300)}", err=True)
    raise typer.Exit(ERROR_EXIT)


def _load_settings() -> tuple[Providers, Endpoints]:
    """The user's override files, with a warning for each broken one."""
    providers, providers_warning = load_user_providers()
    endpoints, endpoints_warning = load_user_endpoints()
    for warning in (providers_warning, endpoints_warning):
        if warning:
            # stderr, so --json output stays valid JSON.
            typer.echo(f"Warning: {warning}", err=True)
    return providers, endpoints


def _run_with_spinner(
    console: Console,
    timeout: float,
    providers: Providers,
    endpoints: Endpoints,
    baselines: Mapping[str, Baseline] | None = None,
) -> RunResult:
    # The spinner disappears when the block ends. On a non-terminal (a pipe, a
    # test) Rich shows nothing.
    with console.status("Checking your connection..."):
        return run(timeout, providers, endpoints, baselines)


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
