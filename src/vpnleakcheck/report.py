"""The terminal report: verdict first, one row per check, then what to do.

A row is its label, value and badge. A note, when there is one, goes on its
own line underneath, so it can't be squeezed out on a narrow terminal.

Rendering only: it reads `CheckResult`s and the `VerdictResult` and decides
nothing. A check never marks itself as a leak (an ISP resolver comes back
`ok` with class isp/residential), so each row's badge comes from the
verdict's reason codes, mapped to the check they are about.
"""

from collections.abc import Container, Iterable, Sequence
from datetime import datetime

from rich.cells import cell_len
from rich.console import Console, RenderableType
from rich.padding import Padding
from rich.text import Text

from vpnleakcheck.baseline import Baseline, Match, MatchKind
from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.checks.dns import DNS_CHECK
from vpnleakcheck.checks.interfaces import INTERFACE_CHECK
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.history import UNKNOWN_NETWORK, Run
from vpnleakcheck.killswitch import KillSwitchResult, Outcome, Why
from vpnleakcheck.result import CheckResult, Owner, Status
from vpnleakcheck.sanitize import clean
from vpnleakcheck.verdict import (
    REASON_CHECK,
    Reason,
    Verdict,
    VerdictResult,
    leaking_checks,
)

INDENT = 2  # spaces before every line of the report
GAP = 2  # spaces between columns
# Widest the value column gets: an IPv6 address plus a short owner name. A row
# with a value this wide exactly fills an 80-column terminal.
VALUE_WIDTH = 50

# Rows in display order, with their labels. DNS stays last: the configured
# resolvers line is printed right after the table.
ROWS = {
    INTERFACE_CHECK: "VPN interface",
    CAPTIVE_PORTAL_CHECK: "Wi-Fi login",
    IPV4_CHECK: "Public IPv4",
    IPV6_CHECK: "Public IPv6",
    DNS_CHECK: "DNS resolver",
}

# Each reason's short plain-English note.
REASON_TEXT: dict[Reason, str] = {
    Reason.CAPTIVE_PORTAL: "this network wants you to log in",
    Reason.IPV4_ISP: "owned by an internet provider, not a VPN",
    Reason.IPV4_MOBILE: "owned by a mobile network, not a VPN",
    Reason.NO_VPN: "not a VPN address, and no VPN tunnel is up",
    Reason.IPV6_ISP: "reaches the internet outside the VPN (internet provider)",
    Reason.IPV6_MOBILE: "reaches the internet outside the VPN (mobile network)",
    Reason.DNS_RESOLVER_ISP: "an internet provider's resolver, not the VPN's",
    Reason.DNS_RESOLVER_MOBILE: "a mobile network's resolver, not the VPN's",
    Reason.VPN_INTERFACE_UNAVAILABLE: "couldn't read the network interfaces",
    Reason.IPV4_UNAVAILABLE: "no IPv4 service answered",
    Reason.IPV4_SERVICES_DISAGREE: "the IP services gave different addresses",
    Reason.IPV4_OWNER_UNKNOWN: "couldn't tell who owns this address",
    Reason.IPV6_UNAVAILABLE: "couldn't tell whether IPv6 works",
    Reason.IPV6_SERVICES_DISAGREE: "the IP services gave different addresses",
    Reason.IPV6_OWNER_UNKNOWN: "couldn't tell who owns this address",
    Reason.DNS_UNAVAILABLE: "the resolver lookup failed",
    Reason.DNS_RESOLVER_SUSPICIOUS: "the network answered with a made-up address",
    Reason.DNS_RESOLVER_PUBLIC: "public DNS: can't tell if it goes through the VPN",
    Reason.DNS_OWNER_UNKNOWN: "couldn't tell who owns this resolver",
    Reason.VPN_INTERFACE_NOT_FOUND: "none seen, but the IPv4 is a VPN's (router VPN?)",
}

# What a baseline match says on its row. {} is the network(s) it matched.
MATCH_TEXT: dict[MatchKind, str] = {
    MatchKind.IPV4: "the IPv4 address of your {}",
    MatchKind.ASN: "same provider as your {}",
    MatchKind.IPV6_PREFIX: "the IPv6 prefix of your {}",
    MatchKind.RESOLVER: "the DNS resolver of your {}",
}
BASELINE_TIP = "Tip: at home with the VPN off, run 'vpnleakcheck baseline'."

# Reasons that only add a note and never make a row look wrong.
NOTE_REASONS = {Reason.VPN_INTERFACE_NOT_FOUND}

VERDICT_STYLE = {
    Verdict.PROTECTED: "bold green",
    Verdict.LEAKING: "bold red",
    Verdict.NOT_PROTECTED: "bold red",
    Verdict.UNCERTAIN: "bold yellow",
    Verdict.LOG_IN_FIRST: "bold yellow",
}

BADGE_STYLE = {
    "ok": "green",
    "LEAK": "bold red",
    "check": "yellow",
    "unavailable": "yellow",
    "not trusted": "dim",
}
# Label and badge never shrink: on a narrow terminal the value is cut instead.
LABEL_WIDTH = max(len(label) for label in ROWS.values())
BADGE_WIDTH = max(len(badge) for badge in BADGE_STYLE)

DNS_FIX = (
    "turn on your VPN's DNS protection, or set DNS manually "
    "to your VPN provider's resolver"
)
IPV6_FIX = "turn on your VPN's IPv6 leak protection, or turn off IPv6 for this network"
AGAIN = "then run vpnleakcheck again."


def render_report(
    console: Console,
    results: Iterable[CheckResult],
    verdict: VerdictResult,
    resolvers: Sequence[ConfiguredResolver] = (),
    *,
    suggest_baseline: bool = False,
) -> None:
    """Print the full report for one run to `console`."""
    by_name = {result.name: result for result in results}

    console.print()
    console.print(_indent(_headline(verdict)))
    console.print()

    checks = {
        name: by_name.get(name, CheckResult(name=name, status=Status.UNAVAILABLE))
        for name in ROWS
    }
    values = {name: _value_text(check) for name, check in checks.items()}

    # One width for every row, so the badges line up: the longest value, capped,
    # and never so wide that the badge would fall off the screen.
    value_column = INDENT + LABEL_WIDTH + GAP  # where values and notes start
    room = console.width - value_column - GAP - BADGE_WIDTH
    longest = max(cell_len(value) for value in values.values())
    value_width = max(1, min(longest, VALUE_WIDTH, room))

    for name, label in ROWS.items():
        badge, note = _badge_and_note(checks[name], verdict)
        value = Text(values[name])
        value.truncate(value_width, overflow="ellipsis", pad=True)
        space = " " * GAP
        line = Text.assemble(label.ljust(LABEL_WIDTH), space, value, space, badge)
        console.print(_indent(line))
        if note.plain:
            # Wraps if it has to, staying lined up under the value.
            console.print(_indent(note, value_column))

    # DNS is the last row, so this lands under it, lined up with its value.
    if resolvers:
        console.print(_indent(_resolvers_line(resolvers), value_column))

    fix = _fix(verdict)
    if fix:
        console.print()
        console.print(_indent(Text(fix)))
    if suggest_baseline:
        console.print()
        console.print(_indent(Text(BASELINE_TIP, style="dim")))
    console.print()


def render_baseline(console: Console, name: str, baseline: Baseline) -> None:
    """Print one baseline, as saved or about to be saved."""
    owner = _owner_text(Owner(baseline.org, baseline.asn, baseline.country))
    resolver = baseline.resolver or "none"
    if baseline.resolver_asn is not None:
        resolver += f" (AS{baseline.resolver_asn})"
    rows = {
        "IPv4": baseline.ipv4,
        "Network": f"AS{baseline.asn}  {owner}",
        "IPv6": baseline.ipv6_prefix or "none",
        "Resolver": resolver,
    }
    width = max(len(label) for label in rows)

    console.print()
    console.print(_indent(Text(f"{name}  (saved {baseline.saved})", style="bold")))
    for label, value in rows.items():
        line = Text(f"{label.ljust(width)}{' ' * GAP}{value}")
        console.print(_indent(line, INDENT * 2))
    console.print()


KILLSWITCH_STYLE = {
    Outcome.PASS: "bold green",
    Outcome.FAIL: "bold red",
    Outcome.INCONCLUSIVE: "bold yellow",
}
KILLSWITCH_TEXT = {
    Why.BLOCKED: "nothing got out while the VPN was off",
    Why.EXPOSED: "traffic got out with an address that isn't the VPN's",
    Why.NO_POLLS: "no requests were made",
    Why.VPN_STILL_SEEN: "the VPN's address was still seen. Was it disconnected, "
    "or did it reconnect by itself?",
    Why.UNREADABLE_ANSWER: "something answered without an IP address, so traffic "
    "may not be fully blocked",
    Why.VPN_NOT_BACK: "requests failed, but the VPN's address never came back, so "
    "the network itself may have been down",
}
MANUAL_DISCONNECT = (
    "Many VPN apps turn the kill switch off when you disconnect yourself, so this "
    "shows what happens then, not after an unexpected drop."
)


def render_killswitch(console: Console, result: KillSwitchResult) -> None:
    """Print the kill-switch result and any address that got out."""
    text = f"{result.outcome}: {KILLSWITCH_TEXT[result.why]}"
    console.print()
    console.print(_indent(Text(text, style=KILLSWITCH_STYLE[result.outcome])))
    for poll in result.exposed:
        owner = _owner_text(poll.owner)
        line = f"{poll.address} ({owner})" if owner else str(poll.address)
        console.print(_indent(Text(clean(line)), INDENT * 2))
    if result.outcome is Outcome.FAIL:
        console.print()
        console.print(_indent(Text(MANUAL_DISCONNECT)))
    console.print()


def render_history(console: Console, runs: Sequence[Run]) -> None:
    """Print past runs, one line each with a note underneath."""
    if not runs:
        console.print("No runs recorded yet.")
        return
    verdict_width = max(len(verdict) for verdict in Verdict)
    console.print()
    for run in runs:
        # Stored in UTC, shown in this computer's time zone.
        when = datetime.fromisoformat(run.timestamp).astimezone()
        start = f"{when:%Y-%m-%d %H:%M}{' ' * GAP}"
        line = Text.assemble(
            start,
            (run.verdict.ljust(verdict_width), VERDICT_STYLE[run.verdict]),
            " " * GAP,
            _place(run),
        )
        console.print(_indent(line))
        owner = run.checks.get(IPV4_CHECK, {}).get("owner")
        note = _summary(
            run.verdict,
            run.reasons,
            owner=Owner(**owner) if owner else None,
            leaking={
                name
                for name, check in run.checks.items()
                if check.get("status") == Status.LEAK
            },
        )
        if note:
            console.print(_indent(Text(note, style="dim"), INDENT + len(start)))
    console.print()


def _place(run: Run) -> str:
    """The user's label and the Wi-Fi name, whichever are known."""
    network = clean(run.network)
    if not run.label:
        return network
    label = clean(run.label)
    return label if run.network == UNKNOWN_NETWORK else f"{label} ({network})"


def _summary(
    verdict: Verdict,
    reasons: Iterable[str],
    *,
    owner: Owner | None,
    leaking: Container[str],
) -> str:
    """Whose address websites saw, then what leaked or what was in doubt."""
    parts = [_owner_text(owner)]
    leaks = [label for name, label in ROWS.items() if name in leaking]
    if leaks:
        parts.append(f"leak: {', '.join(leaks)}")
    elif verdict is not Verdict.PROTECTED:
        # Reasons read back from history are plain strings; StrEnum keys match.
        parts += [
            f"{ROWS[REASON_CHECK[reason]]}: {REASON_TEXT[reason]}"
            for reason in reasons
            if reason in REASON_CHECK
        ]
    return " · ".join(part for part in parts if part)


def render_watch_line(
    console: Console,
    when: datetime,
    results: Iterable[CheckResult],
    verdict: VerdictResult,
) -> None:
    """One change seen by `watch`: the time and verdict, with a note underneath."""
    start = f"{when:%H:%M:%S}{' ' * GAP}"
    style = VERDICT_STYLE[verdict.verdict]
    console.print(_indent(Text.assemble(start, (verdict.verdict, style))))
    note = _summary(
        verdict.verdict,
        verdict.reasons,
        owner=next((r.owner for r in results if r.name == IPV4_CHECK), None),
        leaking=leaking_checks(verdict),
    )
    if note:
        console.print(_indent(Text(note, style="dim"), INDENT + len(start)))


def _indent(renderable: RenderableType, left: int = INDENT) -> Padding:
    """Shift a block `left` spaces to the right."""
    return Padding(renderable, (0, 0, 0, left))


def _headline(verdict: VerdictResult) -> Text:
    """`LEAKING: your DNS bypasses the VPN`, coloured by verdict."""
    match verdict.verdict:
        case Verdict.PROTECTED:
            summary = "your traffic goes through the VPN"
        case Verdict.NOT_PROTECTED:
            summary = "websites can see your real network"
        case Verdict.LEAKING:
            rows = leaking_checks(verdict)
            leaking = [
                part
                for part, row in (("DNS", DNS_CHECK), ("IPv6", IPV6_CHECK))
                if row in rows
            ]
            subject = " and ".join(leaking) or "something"
            verb = "bypass" if len(leaking) > 1 else "bypasses"
            summary = f"your {subject} {verb} the VPN"
        case Verdict.UNCERTAIN:
            summary = "some checks couldn't confirm your VPN is working"
        case Verdict.LOG_IN_FIRST:
            summary = "log in to this Wi-Fi first"
    label = str(verdict.verdict)
    if Reason.BASELINE_VERIFIED in verdict.reasons:
        label += " (verified)"
    return Text(f"{label}: {summary}", style=VERDICT_STYLE[verdict.verdict])


def _value_text(check: CheckResult) -> str:
    """What the row shows in its value column."""
    if check.status is Status.UNAVAILABLE:
        return "-"
    if check.name == INTERFACE_CHECK:
        return f"{check.value} up" if check.value else "none up"
    if check.name == CAPTIVE_PORTAL_CHECK:
        if check.status is Status.WARNING:
            return clean(check.value) if check.value else "login page"
        return "none"
    if check.value is None:
        return "none reachable" if check.name == IPV6_CHECK else "-"
    owner = _owner_text(check.owner)
    value = clean(check.value)
    return f"{value} ({owner})" if owner else value


def _owner_text(owner: Owner | None) -> str:
    """`Cloudflare, Inc., US` from an Owner; empty if nothing is known."""
    if owner is None:
        return ""
    name = owner.org
    # RIPEstat holders from ARIN read "CLOUDFLARENET - Cloudflare, Inc.":
    # show the full name. Other formats are shown as they are.
    if name and " - " in name:
        name = name.split(" - ", 1)[1]
    if not name and owner.asn is not None:
        name = f"AS{owner.asn}"
    return clean(", ".join(part for part in (name, owner.country) if part))


def _badge_and_note(check: CheckResult, verdict: VerdictResult) -> tuple[Text, Text]:
    """The status badge and the short note for one row."""
    # .get: baseline reasons have no fixed row; their notes come from matches.
    reasons = [r for r in verdict.reasons if REASON_CHECK.get(r) == check.name]
    matches = [m for m in verdict.matches if m.check == check.name]
    note = "; ".join([REASON_TEXT[r] for r in reasons] + _match_notes(matches))

    if verdict.verdict is Verdict.LOG_IN_FIRST and check.name != CAPTIVE_PORTAL_CHECK:
        badge = "not trusted"  # behind a portal the other checks mean little
    elif check.name in leaking_checks(verdict):
        badge = "LEAK"
    elif check.status is Status.UNAVAILABLE:
        badge = "unavailable"
    elif check.status is Status.WARNING or any(r not in NOTE_REASONS for r in reasons):
        badge = "check"
    else:
        badge = "ok"

    # A failed or odd check with no verdict reason still says why.
    if not note and check.status in (Status.UNAVAILABLE, Status.WARNING):
        note = clean(check.reason)
    return Text(badge, style=BADGE_STYLE[badge]), Text(note, style="dim")


def _match_notes(matches: Sequence[Match]) -> list[str]:
    """One note per kind of match, naming every network it applies to.

    Names need no cleaning: baseline.check_name allows only safe characters.
    """
    notes = []
    for kind, text in MATCH_TEXT.items():
        names = [f"'{m.baseline}'" for m in matches if m.kind is kind]
        if names:
            noun = "network" if len(names) == 1 else "networks"
            notes.append(text.format(f"{' and '.join(names)} {noun}"))
    return notes


def _resolvers_line(resolvers: Sequence[ConfiguredResolver]) -> Text:
    """`configured: 10.2.0.1 (utun4), 192.168.0.1 (en0)`, in grey."""
    parts = [
        f"{r.address} ({r.interface})" if r.interface else r.address for r in resolvers
    ]
    return Text(clean("configured: " + ", ".join(parts), limit=200), style="dim")


def _fix(verdict: VerdictResult) -> str:
    """What to do next, or empty when nothing needs doing."""
    match verdict.verdict:
        case Verdict.PROTECTED:
            return ""
        case Verdict.LOG_IN_FIRST:
            return (
                "Fix: open a browser and log in to this Wi-Fi, then connect "
                "your VPN and run vpnleakcheck again."
            )
        case Verdict.NOT_PROTECTED:
            return f"Fix: connect your VPN (or check it really connected), {AGAIN}"
        case Verdict.LEAKING:
            rows = leaking_checks(verdict)
            fixes = [
                fix
                for row, fix in ((DNS_CHECK, DNS_FIX), (IPV6_CHECK, IPV6_FIX))
                if row in rows
            ]
            return f"Fix: {', and '.join(fixes)}, {AGAIN}"
        case Verdict.UNCERTAIN:
            return (
                "Check your connection and run vpnleakcheck again. "
                "If it stays uncertain, look at the rows not marked 'ok'."
            )
