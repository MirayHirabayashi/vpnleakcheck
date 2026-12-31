"""Tests for the command-line interface.

The CLI only wires things together, so these tests replace `run` with a fake
that returns a canned result. The checks themselves are tested elsewhere;
nothing here touches the network.
"""

import json
import sys
from dataclasses import replace
from importlib.metadata import version
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vpnleakcheck import cli
from vpnleakcheck.baseline import Baseline, save_baseline
from vpnleakcheck.checks.ownership import Providers
from vpnleakcheck.cli import app, entry
from vpnleakcheck.endpoints import Endpoints
from vpnleakcheck.history import history_path, read_runs
from vpnleakcheck.result import CheckResult, Status
from vpnleakcheck.run import RunResult
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult

# TERM=dumb makes Rich print plain text. Without it, Typer forces coloured
# output on GitHub Actions, and the ANSI codes split "--version" in two.
runner = CliRunner(env={"TERM": "dumb"})

OFFLINE = RunResult(
    results=(CheckResult("ipv4", Status.UNAVAILABLE),),
    verdict=VerdictResult(Verdict.UNCERTAIN, (Reason.IPV4_UNAVAILABLE,)),
    resolvers=(),
)


@pytest.fixture
def fake_run(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Replace the real run; returns the list of timeouts it was called with."""
    calls: list[float] = []

    def fake(
        timeout: float,
        providers: Providers,
        endpoints: Endpoints,
        baselines: dict[str, Baseline],
    ) -> RunResult:
        calls.append(timeout)
        return OFFLINE

    monkeypatch.setattr(cli, "run", fake)
    return calls


def test_version_prints_name_and_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.output.strip() == f"vpnleakcheck {version('vpnleakcheck')}"


def test_version_exits_before_running_checks(fake_run: list[float]) -> None:
    runner.invoke(app, ["--version"])

    assert fake_run == []


def test_help_lists_the_options() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "--version" in result.output
    assert "--timeout" in result.output
    assert "--json" in result.output


def test_default_run_prints_the_report(fake_run: list[float]) -> None:
    result = runner.invoke(app, [])

    assert "UNCERTAIN" in result.output
    assert "Public IPv4" in result.output


def test_default_timeout_is_five_seconds(fake_run: list[float]) -> None:
    runner.invoke(app, [])

    assert fake_run == [5.0]


def test_timeout_option_is_passed_on(fake_run: list[float]) -> None:
    runner.invoke(app, ["--timeout", "2"])

    assert fake_run == [2.0]


def test_timeout_below_half_a_second_is_refused(fake_run: list[float]) -> None:
    result = runner.invoke(app, ["--timeout", "0"])

    assert result.exit_code != 0
    assert fake_run == []


@pytest.mark.parametrize(
    ("verdict", "code"),
    [
        (Verdict.PROTECTED, 0),
        (Verdict.LEAKING, 1),
        (Verdict.NOT_PROTECTED, 1),
        (Verdict.UNCERTAIN, 2),
        (Verdict.LOG_IN_FIRST, 2),
    ],
)
@pytest.mark.parametrize("args", [[], ["--json"]])
def test_exit_code_follows_the_verdict(
    monkeypatch: pytest.MonkeyPatch, verdict: Verdict, code: int, args: list[str]
) -> None:
    outcome = replace(OFFLINE, verdict=VerdictResult(verdict))
    monkeypatch.setattr(cli, "run", lambda *args: outcome)

    result = runner.invoke(app, args)

    assert result.exit_code == code


def test_json_prints_only_json(fake_run: list[float]) -> None:
    result = runner.invoke(app, ["--json"])

    assert json.loads(result.output)["verdict"] == "UNCERTAIN"


def test_broken_user_file_warns_and_still_runs(
    fake_run: list[float], user_config: Path
) -> None:
    (user_config / "known_providers.json").write_text("{", encoding="utf-8")

    result = runner.invoke(app, ["--json"])

    assert result.exit_code == 2
    assert "Warning: ignoring" in result.stderr
    # stdout is still only JSON.
    assert json.loads(result.stdout)["verdict"] == "UNCERTAIN"


def test_broken_endpoints_file_warns_and_still_runs(
    fake_run: list[float], user_config: Path
) -> None:
    (user_config / "endpoints.json").write_text("{", encoding="utf-8")

    result = runner.invoke(app, ["--json"])

    assert "Warning: ignoring" in result.stderr
    assert "endpoints.json" in result.stderr
    assert fake_run == [5.0]


HOME_NETWORK = Baseline(saved="2026-12-30", ipv4="73.15.20.30", asn=7922)


def test_saved_baselines_reach_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    save_baseline("home", HOME_NETWORK)
    seen: list[object] = []

    def fake(*args: object) -> RunResult:
        seen.append(args[3])
        return OFFLINE

    monkeypatch.setattr(cli, "run", fake)

    result = runner.invoke(app, [])

    assert seen == [{"home": HOME_NETWORK}]
    assert "Tip:" not in result.output


def test_report_suggests_a_baseline_when_none_is_saved(fake_run: list[float]) -> None:
    result = runner.invoke(app, [])

    assert "vpnleakcheck baseline" in result.output


def test_broken_baselines_file_warns_and_still_runs(
    fake_run: list[float], user_config: Path
) -> None:
    (user_config / "baselines.json").write_text("{", encoding="utf-8")

    result = runner.invoke(app, [])

    assert result.exit_code == 2
    assert "Warning: ignoring" in result.stderr
    assert "Tip:" not in result.output


def run_entry(monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    """Run the real command function as the shell would; return its exit code."""
    monkeypatch.setattr(sys, "argv", ["vpnleakcheck", *args])
    with pytest.raises(SystemExit) as exit_info:
        entry()
    return exit_info.value.code or 0


def test_entry_passes_the_verdict_code_on(
    monkeypatch: pytest.MonkeyPatch, fake_run: list[float]
) -> None:
    assert run_entry(monkeypatch) == 2


def test_entry_version_exits_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run_entry(monkeypatch, "--version") == 0


@pytest.mark.parametrize("args", [["--nope"], ["--timeout", "abc"]])
def test_usage_error_exits_three(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_run: list[float],
    args: list[str],
) -> None:
    assert run_entry(monkeypatch, *args) == 3
    assert "Error" in capsys.readouterr().err
    assert fake_run == []


def test_crash_exits_three(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*args: object) -> RunResult:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "run", broken)

    assert run_entry(monkeypatch) == 3
    assert "boom" in capsys.readouterr().err


@pytest.mark.parametrize("args", [[], ["--json"]])
def test_every_run_is_recorded(fake_run: list[float], args: list[str]) -> None:
    runner.invoke(app, args)

    [run] = read_runs()
    assert run.verdict is Verdict.UNCERTAIN


def test_a_broken_history_warns_and_keeps_the_verdict(
    fake_run: list[float],
) -> None:
    history_path().parent.mkdir(parents=True)
    history_path().write_text("not a database " * 20)

    result = runner.invoke(app, ["--json"])

    assert result.exit_code == 2
    assert json.loads(result.stdout)["verdict"] == "UNCERTAIN"
    assert "not saved to history" in result.stderr


def test_history_lists_runs_and_runs_no_checks(fake_run: list[float]) -> None:
    runner.invoke(app, [])
    runner.invoke(app, [])

    result = runner.invoke(app, ["history", "--last", "1"])

    assert result.exit_code == 0
    assert result.output.count("UNCERTAIN") == 1
    assert len(fake_run) == 2


def test_history_with_nothing_saved() -> None:
    result = runner.invoke(app, ["history"])

    assert result.exit_code == 0
    assert "No runs recorded yet." in result.output


def test_history_with_a_broken_database_fails() -> None:
    history_path().parent.mkdir(parents=True)
    history_path().write_text("not a database " * 20)

    result = runner.invoke(app, ["history"])

    assert result.exit_code == 3
    assert "Error: can't use" in result.stderr


def test_history_rejects_last_zero() -> None:
    assert runner.invoke(app, ["history", "--last", "0"]).exit_code != 0


@pytest.mark.parametrize("kind", ["csv", "json"])
def test_history_export_prints_only_the_data(fake_run: list[float], kind: str) -> None:
    runner.invoke(app, [])

    result = runner.invoke(app, ["history", "--export", kind])

    assert result.exit_code == 0
    if kind == "json":
        assert json.loads(result.stdout)[0]["verdict"] == "UNCERTAIN"
    else:
        header, row = result.stdout.splitlines()
        assert header.startswith('"timestamp","network"')
        assert '"UNCERTAIN"' in row


def test_history_clear_deletes_every_run(fake_run: list[float]) -> None:
    runner.invoke(app, [])

    result = runner.invoke(app, ["history", "--clear"])

    assert result.output.strip() == "Deleted 1 run."
    assert read_runs() == []


@pytest.mark.parametrize(
    "extra", [["--last", "1"], ["--export", "csv"]], ids=["last", "export"]
)
def test_history_clear_refuses_other_options(
    fake_run: list[float], extra: list[str]
) -> None:
    runner.invoke(app, [])

    result = runner.invoke(app, ["history", "--clear", *extra])

    assert result.exit_code != 0
    assert len(read_runs()) == 1


def test_history_rejects_an_unknown_export_format() -> None:
    assert runner.invoke(app, ["history", "--export", "xml"]).exit_code != 0


def test_a_run_records_the_network_and_label(
    fake_run: list[float], network_name: str
) -> None:
    runner.invoke(app, ["--label", "  hotel lobby "])

    [run] = read_runs()
    assert (run.network, run.label) == (network_name, "hotel lobby")


def test_a_blank_label_is_no_label(fake_run: list[float]) -> None:
    runner.invoke(app, ["--label", "  "])

    assert read_runs()[0].label is None


def test_label_before_a_command_is_refused() -> None:
    assert runner.invoke(app, ["--label", "x", "history"]).exit_code != 0
