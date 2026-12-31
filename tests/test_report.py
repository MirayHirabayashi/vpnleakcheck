"""Tests for the Rich terminal report.

Each test renders into a plain-text console (no colour, fixed width) and
checks the words a user would read. No network: the results are made up.
"""

import io

import pytest
from rich.console import Console

from vpnleakcheck.baseline import Match, MatchKind
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.report import (
    MATCH_TEXT,
    NOTE_REASONS,
    REASON_TEXT,
    ROWS,
    render_report,
)
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.verdict import (
    LEAK_REASONS,
    REASON_CHECK,
    Reason,
    Verdict,
    VerdictResult,
)

VPN = Owner(org="M247 M247 Europe SRL", asn=9009, country="NL")
ISP = Owner(org="COMCAST-7922 - Comcast Cable Communications, LLC", asn=7922)

PROTECTED_RUN = [
    CheckResult("vpn_interface", Status.OK, value="utun4"),
    CheckResult("captive_portal", Status.OK),
    CheckResult(
        "ipv4",
        Status.OK,
        value="185.65.134.1",
        owner=VPN,
        classification=Classification.VPN_HOSTING,
    ),
    CheckResult("ipv6", Status.OK),
    CheckResult(
        "dns",
        Status.OK,
        value="185.65.134.53",
        owner=VPN,
        classification=Classification.VPN_HOSTING,
    ),
]


def render(
    results: list[CheckResult],
    verdict: VerdictResult,
    resolvers: tuple[ConfiguredResolver, ...] = (),
    width: int = 120,
) -> str:
    out = io.StringIO()
    console = Console(file=out, width=width, color_system=None, highlight=False)
    render_report(console, results, verdict, resolvers)
    return out.getvalue()


def replace(name: str, new: CheckResult) -> list[CheckResult]:
    """PROTECTED_RUN with the check called `name` swapped for `new`."""
    return [new if r.name == name else r for r in PROTECTED_RUN]


def row(output: str, label: str) -> str:
    """The one line of `output` that starts with `label`."""
    (line,) = [ln for ln in output.splitlines() if ln.strip().startswith(label)]
    return line


def note(output: str, label: str) -> str:
    """The line under the row that starts with `label`."""
    lines = output.splitlines()
    return lines[lines.index(row(output, label)) + 1].strip()


# --- Lookup tables --------------------------------------------------------


def test_every_reason_has_a_row_and_a_note() -> None:
    # Baseline reasons get their rows and notes in M6.2b.
    reasons = {r for r in Reason if not r.startswith("baseline_")}
    # Baseline reasons have no fixed row: their notes come from the matches.
    baseline_reasons = {r for r in Reason if r.value.startswith("baseline_")}
    assert set(REASON_CHECK) == reasons - baseline_reasons
    assert set(REASON_TEXT) == reasons - baseline_reasons
    assert set(REASON_CHECK.values()) <= set(ROWS)
    assert not LEAK_REASONS & NOTE_REASONS


# --- Headline and fix -----------------------------------------------------


def test_protected_report_has_headline_rows_and_no_fix() -> None:
    output = render(PROTECTED_RUN, VerdictResult(Verdict.PROTECTED))

    assert "PROTECTED: your traffic goes through the VPN" in output
    for label in ROWS.values():
        assert label in output
    assert "Fix:" not in output
    assert "LEAK" not in output


def test_headline_comes_before_the_rows() -> None:
    output = render(PROTECTED_RUN, VerdictResult(Verdict.PROTECTED))

    assert output.index("PROTECTED:") < output.index("VPN interface")


@pytest.mark.parametrize(
    ("reasons", "headline", "fix_words"),
    [
        ((Reason.DNS_RESOLVER_ISP,), "your DNS bypasses the VPN", ["DNS protection"]),
        ((Reason.IPV6_MOBILE,), "your IPv6 bypasses the VPN", ["IPv6 leak"]),
        (
            (Reason.IPV6_ISP, Reason.DNS_RESOLVER_ISP),
            "your DNS and IPv6 bypass the VPN",
            ["DNS protection", "IPv6 leak"],
        ),
    ],
)
def test_leaking_headline_and_fix_name_what_leaks(
    reasons: tuple[Reason, ...], headline: str, fix_words: list[str]
) -> None:
    output = render(PROTECTED_RUN, VerdictResult(Verdict.LEAKING, reasons))

    assert f"LEAKING: {headline}" in output
    for words in fix_words:
        assert words in output


@pytest.mark.parametrize(
    ("verdict", "reason", "headline"),
    [
        (Verdict.NOT_PROTECTED, Reason.IPV4_ISP, "NOT PROTECTED:"),
        (Verdict.UNCERTAIN, Reason.DNS_UNAVAILABLE, "UNCERTAIN:"),
        (Verdict.LOG_IN_FIRST, Reason.CAPTIVE_PORTAL, "LOG IN FIRST:"),
    ],
)
def test_every_bad_verdict_has_a_headline_and_a_fix(
    verdict: Verdict, reason: Reason, headline: str
) -> None:
    output = render(PROTECTED_RUN, VerdictResult(verdict, (reason,)))

    assert headline in output
    assert "vpnleakcheck again" in output


# --- Rows -----------------------------------------------------------------


def test_ok_rows_show_values_and_owners() -> None:
    output = render(PROTECTED_RUN, VerdictResult(Verdict.PROTECTED))

    assert "utun4 up" in row(output, "VPN interface")
    assert "185.65.134.1 (M247 M247 Europe SRL, NL)" in row(output, "Public IPv4")
    assert "none reachable" in row(output, "Public IPv6")
    assert row(output, "DNS resolver").rstrip().endswith("ok")


def test_arin_holder_is_shortened_to_the_full_name() -> None:
    results = replace(
        "ipv4",
        CheckResult(
            "ipv4",
            Status.OK,
            value="73.1.2.3",
            owner=ISP,
            classification=Classification.ISP_RESIDENTIAL,
        ),
    )
    output = render(results, VerdictResult(Verdict.NOT_PROTECTED, (Reason.IPV4_ISP,)))

    line = row(output, "Public IPv4")
    assert "73.1.2.3 (Comcast Cable Communications, LLC)" in line
    assert "COMCAST-7922" not in line


def test_owner_with_only_an_asn_shows_the_asn() -> None:
    results = replace(
        "ipv4", CheckResult("ipv4", Status.OK, value="9.9.9.1", owner=Owner(asn=64500))
    )
    output = render(results, VerdictResult(Verdict.PROTECTED))

    assert "9.9.9.1 (AS64500)" in row(output, "Public IPv4")


def test_leak_reason_marks_its_row_leak_with_a_note() -> None:
    output = render(
        PROTECTED_RUN, VerdictResult(Verdict.LEAKING, (Reason.DNS_RESOLVER_ISP,))
    )

    dns_row = row(output, "DNS resolver")
    assert "LEAK" in dns_row
    assert "internet provider's resolver" in note(output, "DNS resolver")
    assert "LEAK" not in row(output, "Public IPv4")


def test_doubt_reason_marks_its_row_check() -> None:
    output = render(
        PROTECTED_RUN, VerdictResult(Verdict.UNCERTAIN, (Reason.DNS_RESOLVER_PUBLIC,))
    )

    assert "check" in row(output, "DNS resolver")
    assert "public DNS" in note(output, "DNS resolver")


def test_unavailable_check_shows_dash_and_the_verdict_note() -> None:
    failed = CheckResult("dns", Status.UNAVAILABLE, reason="The DNS lookup timed out")
    output = render(
        replace("dns", failed),
        VerdictResult(Verdict.UNCERTAIN, (Reason.DNS_UNAVAILABLE,)),
    )

    dns_row = row(output, "DNS resolver")
    assert " - " in dns_row
    assert "unavailable" in dns_row
    assert "resolver lookup failed" in note(output, "DNS resolver")


def test_failed_check_without_a_verdict_reason_shows_its_own_reason() -> None:
    portal = CheckResult(
        "captive_portal", Status.UNAVAILABLE, reason="Couldn't reach the probe"
    )
    output = render(replace("captive_portal", portal), VerdictResult(Verdict.PROTECTED))

    assert note(output, "Wi-Fi login") == "Couldn't reach the probe"


def test_check_missing_from_results_shows_as_unavailable() -> None:
    results = [r for r in PROTECTED_RUN if r.name != "ipv6"]
    output = render(results, VerdictResult(Verdict.UNCERTAIN))

    assert "unavailable" in row(output, "Public IPv6")


def test_note_reason_adds_text_but_keeps_row_ok() -> None:
    results = replace("vpn_interface", CheckResult("vpn_interface", Status.OK))
    output = render(
        results,
        VerdictResult(Verdict.PROTECTED, (Reason.VPN_INTERFACE_NOT_FOUND,)),
    )

    line = row(output, "VPN interface")
    assert "none up" in line
    assert "router VPN" in note(output, "VPN interface")
    assert " ok " in line


def test_portal_row_shows_login_url_and_others_are_not_trusted() -> None:
    portal = CheckResult(
        "captive_portal", Status.WARNING, value="http://login.hotel.example/"
    )
    output = render(
        replace("captive_portal", portal),
        VerdictResult(Verdict.LOG_IN_FIRST, (Reason.CAPTIVE_PORTAL,)),
    )

    assert "http://login.hotel.example/" in row(output, "Wi-Fi login")
    assert "not trusted" in row(output, "Public IPv4")
    assert "not trusted" not in row(output, "Wi-Fi login")


@pytest.mark.parametrize("width", [40, 60, 80])
def test_narrow_terminal_keeps_the_badge_and_the_whole_note(width: int) -> None:
    output = render(
        PROTECTED_RUN,
        VerdictResult(Verdict.LEAKING, (Reason.DNS_RESOLVER_ISP,)),
        width=width,
    )

    assert row(output, "DNS resolver").rstrip().endswith("LEAK")
    # The note may wrap, so compare with the line breaks taken out.
    assert REASON_TEXT[Reason.DNS_RESOLVER_ISP] in " ".join(output.split())
    assert all(len(line) <= width for line in output.splitlines())


# --- Configured resolvers -------------------------------------------------


def test_configured_resolvers_appear_under_the_dns_row() -> None:
    resolvers = (
        ConfiguredResolver("10.2.0.1", "utun4"),
        ConfiguredResolver("192.168.0.1", "en0"),
        ConfiguredResolver("9.9.9.9"),
    )
    output = render(PROTECTED_RUN, VerdictResult(Verdict.PROTECTED), resolvers)

    lines = output.splitlines()
    dns_index = lines.index(row(output, "DNS resolver"))
    assert lines[dns_index + 1].strip() == (
        "configured: 10.2.0.1 (utun4), 192.168.0.1 (en0), 9.9.9.9"
    )


def test_no_configured_resolvers_means_no_extra_line() -> None:
    output = render(PROTECTED_RUN, VerdictResult(Verdict.PROTECTED))

    assert "configured:" not in output


def test_configured_line_lines_up_with_the_value_column() -> None:
    resolvers = (ConfiguredResolver("10.2.0.1", "utun4"),)
    output = render(PROTECTED_RUN, VerdictResult(Verdict.PROTECTED), resolvers)

    lines = output.splitlines()
    dns_line = row(output, "DNS resolver")
    configured = lines[lines.index(dns_line) + 1]
    assert configured.index("configured:") == dns_line.index("185.65.134.53")


def test_dns_is_the_last_row() -> None:
    assert list(ROWS)[-1] == "dns"


def test_hostile_login_url_is_cleaned() -> None:
    # The Location header comes over plain HTTP: anyone on the Wi-Fi writes it.
    portal = CheckResult(
        "captive_portal",
        Status.WARNING,
        value="http://login.example/\x1b[2J\u202egnp.exe",
    )
    output = render(
        replace("captive_portal", portal),
        VerdictResult(Verdict.LOG_IN_FIRST, (Reason.CAPTIVE_PORTAL,)),
    )

    assert "\x1b" not in output
    assert "\u202e" not in output
    assert "http://login.example/[2Jgnp.exe" in output


def test_hostile_owner_name_is_cleaned_and_capped() -> None:
    # Holder names are written by whoever registered the network.
    hostile = Owner(org="EVIL - Evil\nLEAK  ok" + "x" * 300, asn=64500)
    ipv4 = CheckResult("ipv4", Status.OK, value="185.65.134.1", owner=hostile)
    output = render(replace("ipv4", ipv4), VerdictResult(Verdict.UNCERTAIN))

    line = row(output, "Public IPv4")
    assert "Evil LEAK  ok" in line
    assert "…" in line
    assert "x" * 101 not in line


def test_every_match_kind_has_a_note() -> None:
    assert set(MATCH_TEXT) == set(MatchKind)
    assert {kind.value for kind in MatchKind} <= {r.value for r in Reason}


def test_home_match_marks_its_row_and_names_the_networks() -> None:
    verdict = VerdictResult(
        Verdict.LEAKING,
        (Reason.BASELINE_MATCH_ASN,),
        (
            Match(MatchKind.ASN, "dns", "home"),
            Match(MatchKind.ASN, "dns", "hotspot"),
        ),
    )

    output = render(PROTECTED_RUN, verdict)

    assert "LEAKING: your DNS bypasses the VPN" in output
    assert "LEAK" in row(output, "DNS resolver")
    assert "same provider as your 'home' and 'hotspot' networks" in output
    assert "DNS protection" in output  # the DNS fix


def test_verified_run_says_so_in_the_headline() -> None:
    verdict = VerdictResult(Verdict.PROTECTED, (Reason.BASELINE_VERIFIED,))

    output = render(PROTECTED_RUN, verdict)

    assert "PROTECTED (verified): your traffic goes through the VPN" in output
