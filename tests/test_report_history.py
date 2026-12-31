"""Tests for how history is printed. All values are made up."""

import io
from dataclasses import replace

import pytest
from rich.console import Console

from vpnleakcheck.history import Run
from vpnleakcheck.report import render_history
from vpnleakcheck.verdict import Reason, Verdict

OWNER = {"org": "EXAMPLE-ISP - Example ISP", "asn": 64500, "country": "NL"}


def make_run(
    verdict: Verdict,
    reasons: tuple[str, ...] = (),
    leaking: tuple[str, ...] = (),
    network: str = "unknown network",
) -> Run:
    checks = {
        name: {"status": "leak" if name in leaking else "ok", "owner": None}
        for name in ("ipv4", "ipv6", "dns")
    }
    checks["ipv4"]["owner"] = OWNER
    return Run("2026-12-31T08:30:00Z", network, None, verdict, reasons, checks)


def render(*runs: Run, width: int = 80) -> str:
    out = io.StringIO()
    console = Console(file=out, width=width, color_system=None, highlight=False)
    render_history(console, runs)
    return out.getvalue()


def test_a_leaking_run_names_the_owner_and_what_leaked() -> None:
    output = render(
        make_run(Verdict.LEAKING, (Reason.DNS_RESOLVER_ISP,), ("ipv6", "dns"))
    )

    assert "LEAKING" in output
    assert "unknown network" in output
    assert "Example ISP, NL · leak: Public IPv6, DNS resolver" in output


def test_an_uncertain_run_says_what_was_in_doubt() -> None:
    output = render(make_run(Verdict.UNCERTAIN, (Reason.DNS_UNAVAILABLE,)))

    assert "DNS resolver: the resolver lookup failed" in output


def test_a_protected_run_shows_only_the_owner() -> None:
    output = render(make_run(Verdict.PROTECTED, ("baseline_verified",)))

    assert "Example ISP, NL" in output
    assert "leak" not in output


def test_a_hostile_network_name_cannot_add_lines_or_escapes() -> None:
    output = render(make_run(Verdict.PROTECTED, network="a\nPROTECTED\x1b[2J"))

    assert "\x1b" not in output
    assert "a PROTECTED" in output


@pytest.mark.parametrize(
    ("network", "shown"),
    [("Example Cafe", "lobby (Example Cafe)"), ("unknown network", "lobby")],
)
def test_the_label_is_shown_with_a_known_network(network: str, shown: str) -> None:
    run = replace(make_run(Verdict.PROTECTED, network=network), label="lobby")

    assert render(run).splitlines()[1].rstrip().endswith(shown)


def test_a_narrow_terminal_keeps_the_verdict() -> None:
    output = render(make_run(Verdict.NOT_PROTECTED, network="x" * 90), width=50)

    assert "NOT PROTECTED" in output
