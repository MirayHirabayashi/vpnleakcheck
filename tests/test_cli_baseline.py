"""Tests for the `baseline` command. `run` is faked; all values are made up."""

import sys

import pytest
from typer.testing import CliRunner

from vpnleakcheck import cli
from vpnleakcheck.baseline import baselines_path, load_baselines
from vpnleakcheck.cli import app, entry
from vpnleakcheck.result import CheckResult, Owner, Status
from vpnleakcheck.run import RunResult
from vpnleakcheck.verdict import Verdict, VerdictResult

runner = CliRunner(env={"TERM": "dumb"})


def outcome(tunnel: str | None = None) -> RunResult:
    owner = Owner(org="Example ISP", asn=64500, country="NL")
    return RunResult(
        results=(
            CheckResult("vpn_interface", Status.OK, tunnel),
            CheckResult("ipv4", Status.OK, "8.8.8.8", owner),
        ),
        verdict=VerdictResult(Verdict.NOT_PROTECTED),
        resolvers=(),
    )


@pytest.fixture
def at_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run", lambda *args: outcome())


def test_yes_saves_under_home(at_home: None) -> None:
    result = runner.invoke(app, ["baseline"], input="y\n")

    assert result.exit_code == 0
    assert "Example ISP" in result.output
    assert load_baselines()["home"].ipv4 == "8.8.8.8"
    # The default run didn't also fire.
    assert "Public IPv4" not in result.output


@pytest.mark.parametrize("answer", ["n\n", "\n", ""])
def test_anything_but_yes_saves_nothing(at_home: None, answer: str) -> None:
    result = runner.invoke(app, ["baseline"], input=answer)

    assert result.exit_code == 3
    assert "Nothing saved" in result.output
    assert not baselines_path().exists()


def test_vpn_on_refuses_without_asking(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run", lambda *args: outcome("utun4"))

    result = runner.invoke(app, ["baseline"], input="y\n")

    assert result.exit_code == 3
    assert "utun4" in result.stderr
    assert not baselines_path().exists()


def test_force_saves_with_a_vpn_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run", lambda *args: outcome("utun4"))

    result = runner.invoke(app, ["baseline", "--force"], input="y\n")

    assert result.exit_code == 0
    assert "home" in load_baselines()


def test_show_and_clear_by_name(at_home: None) -> None:
    runner.invoke(app, ["baseline"], input="y\n")
    runner.invoke(app, ["baseline", "--name", "hotspot"], input="y\n")

    everything = runner.invoke(app, ["baseline", "--show"])
    assert "home" in everything.output and "hotspot" in everything.output
    one = runner.invoke(app, ["baseline", "--show", "--name", "hotspot"])
    assert "hotspot" in one.output and "home  (" not in one.output

    assert runner.invoke(app, ["baseline", "--clear"]).exit_code == 0
    assert list(load_baselines()) == ["hotspot"]
    assert runner.invoke(app, ["baseline", "--clear"]).exit_code == 3


def test_show_with_nothing_saved() -> None:
    result = runner.invoke(app, ["baseline", "--show"])

    assert result.exit_code == 0
    assert "No baselines saved" in result.output


def test_broken_file_fails_before_running_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baselines_path().write_text("{", encoding="utf-8")
    monkeypatch.setattr(cli, "run", lambda *args: pytest.fail("ran the checks"))

    for args in (["baseline"], ["baseline", "--show"], ["baseline", "--clear"]):
        result = runner.invoke(app, args)

        assert result.exit_code == 3
        assert "baselines.json" in result.stderr
    assert baselines_path().read_text(encoding="utf-8") == "{"


@pytest.mark.parametrize(
    "args",
    [
        ["baseline", "--show", "--clear"],
        ["baseline", "--name", "../home"],
        ["--json", "baseline"],
        ["--timeout", "2", "baseline"],
    ],
)
def test_usage_errors_exit_three(
    monkeypatch: pytest.MonkeyPatch, at_home: None, args: list[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["vpnleakcheck", *args])

    with pytest.raises(SystemExit) as exit_info:
        entry()

    assert exit_info.value.code == 3
    assert not baselines_path().exists()
