"""Tests for the `killswitch` command, with the network parts faked."""

import pytest
from typer.testing import CliRunner

from vpnleakcheck import cli
from vpnleakcheck.cli import app
from vpnleakcheck.killswitch import Poll
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.run import RunResult
from vpnleakcheck.verdict import Verdict, VerdictResult

runner = CliRunner(env={"TERM": "dumb"})


def run_result(classification: Classification) -> RunResult:
    ipv4 = CheckResult(
        "ipv4",
        Status.OK,
        "8.8.8.8",
        Owner(asn=64500),
        classification=classification,
    )
    interface = CheckResult("vpn_interface", Status.OK, "utun4")
    return RunResult((interface, ipv4), VerdictResult(Verdict.PROTECTED, ()), ())


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> dict:
    """What the fake network does; a test changes the entries it cares about."""
    state = {
        "class": Classification.VPN_HOSTING,
        "polls": [Poll()],
        "back": True,
        "watched": False,
    }

    def watch(*args: object) -> list[Poll]:
        state["watched"] = True
        return state["polls"]

    monkeypatch.setattr(cli, "run", lambda *args: run_result(state["class"]))
    monkeypatch.setattr(cli, "watch_disconnected", watch)
    monkeypatch.setattr(cli, "wait_for_vpn", lambda *args: state["back"])
    return state


@pytest.mark.parametrize(
    ("polls", "back", "word", "code"),
    [
        ([Poll()], True, "PASS", 0),
        ([Poll("9.9.9.9", 64501)], True, "FAIL", 1),
        ([Poll()], False, "INCONCLUSIVE", 2),
    ],
)
def test_outcomes_and_exit_codes(
    network: dict, polls: list[Poll], back: bool, word: str, code: int
) -> None:
    network.update(polls=polls, back=back)

    result = runner.invoke(app, ["killswitch"], input="\n\n")

    assert result.exit_code == code
    assert f"{word}:" in result.output


def test_refuses_without_a_vpn(network: dict) -> None:
    network["class"] = Classification.ISP_RESIDENTIAL

    result = runner.invoke(app, ["killswitch"], input="\n\n")

    assert result.exit_code == 3
    assert not network["watched"]


def test_no_input_cancels_before_polling(network: dict) -> None:
    result = runner.invoke(app, ["killswitch"])

    assert result.exit_code == 3
    assert "cancelled" in result.output
    assert not network["watched"]


def test_a_skipped_reconnect_still_reports_the_leak(network: dict) -> None:
    network["polls"] = [Poll("9.9.9.9", 64501)]

    result = runner.invoke(app, ["killswitch"], input="\n")

    assert result.exit_code == 1
    assert "Check your VPN" in result.output
