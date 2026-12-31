"""Tests for the `watch` command, with the run and the waiting faked."""

import pytest
from typer.testing import CliRunner

from vpnleakcheck import cli
from vpnleakcheck.cli import app
from vpnleakcheck.history import read_runs
from vpnleakcheck.run import RunResult
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult

runner = CliRunner(env={"TERM": "dumb"})

OK = RunResult((), VerdictResult(Verdict.PROTECTED, ()), ())
LEAK = RunResult((), VerdictResult(Verdict.LEAKING, (Reason.DNS_RESOLVER_ISP,)), ())


@pytest.fixture
def rounds(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Script the rounds; Ctrl-C arrives after the last one."""
    state: dict = {"script": [OK], "waits": [], "lookups": []}

    def fake_run(*args: object) -> RunResult:
        state["lookups"].append(args[-1])
        return state["script"][len(state["waits"])]

    def fake_sleep(seconds: float) -> None:
        state["waits"].append(seconds)
        if len(state["waits"]) == len(state["script"]):
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(cli, "sleep", fake_sleep)
    return state


def test_only_changes_are_printed_and_recorded(rounds: dict) -> None:
    rounds["script"] = [OK, OK, LEAK, LEAK, OK]

    result = runner.invoke(app, ["watch"])

    assert result.exit_code == 0
    assert result.output.count("PROTECTED") == 2
    assert result.output.count("LEAKING") == 1
    assert "leak: DNS resolver" in result.output
    assert "Stopped." in result.output
    assert [run.verdict for run in reversed(read_runs())] == [
        Verdict.PROTECTED,
        Verdict.LEAKING,
        Verdict.PROTECTED,
    ]


def test_every_round_shares_one_owner_cache(rounds: dict) -> None:
    rounds["script"] = [OK, OK]

    runner.invoke(app, ["watch"])

    first, second = rounds["lookups"]
    assert first.__self__ is second.__self__


@pytest.mark.parametrize(("args", "wait"), [([], 30), (["--interval", "60"], 60)])
def test_interval(rounds: dict, args: list[str], wait: float) -> None:
    runner.invoke(app, ["watch", *args])

    assert rounds["waits"] == [wait]


def test_interval_has_a_minimum(rounds: dict) -> None:
    assert runner.invoke(app, ["watch", "--interval", "5"]).exit_code != 0
    assert rounds["lookups"] == []
