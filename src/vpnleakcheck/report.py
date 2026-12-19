"""The terminal report: verdict first, one row per check, then what to do.

Rendering only: it reads `CheckResult`s and the `VerdictResult` and decides
nothing. A check never marks itself as a leak (an ISP resolver comes back
`ok` with class isp/residential), so each row's badge comes from the
verdict's reason codes, mapped to the row they belong to.
"""

from collections.abc import Iterable, Sequence

from rich.console import Console, RenderableType
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.checks.dns import DNS_CHECK
from vpnleakcheck.checks.interfaces import INTERFACE_CHECK
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.result import CheckResult, Owner, Status
from vpnleakcheck.sanitize import clean
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult

INDENT = 2  # spaces before every line of the report
GAP = 2  # spaces between columns
# Widest the value column gets: an IPv6 address plus a short owner name. Leaves
# room for the badge and some note on an 80-column terminal.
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

# Which row each reason belongs to, and its short plain-English note.
REASON_ROW: dict[Reason, str] = {
    Reason.CAPTIVE_PORTAL: CAPTIVE_PORTAL_CHECK,
    Reason.IPV4_ISP: IPV4_CHECK,
    Reason.IPV4_MOBILE: IPV4_CHECK,
    Reason.NO_VPN: IPV4_CHECK,
    Reason.IPV6_ISP: IPV6_CHECK,
    Reason.IPV6_MOBILE: IPV6_CHECK,
    Reason.DNS_RESOLVER_ISP: DNS_CHECK,
    Reason.DNS_RESOLVER_MOBILE: DNS_CHECK,
    Reason.VPN_INTERFACE_UNAVAILABLE: INTERFACE_CHECK,
    Reason.IPV4_UNAVAILABLE: IPV4_CHECK,
    Reason.IPV4_SERVICES_DISAGREE: IPV4_CHECK,
    Reason.IPV4_OWNER_UNKNOWN: IPV4_CHECK,
    Reason.IPV6_UNAVAILABLE: IPV6_CHECK,
    Reason.IPV6_SERVICES_DISAGREE: IPV6_CHECK,
    Reason.IPV6_OWNER_UNKNOWN: IPV6_CHECK,
    Reason.DNS_UNAVAILABLE: DNS_CHECK,
    Reason.DNS_RESOLVER_SUSPICIOUS: DNS_CHECK,
    Reason.DNS_RESOLVER_PUBLIC: DNS_CHECK,
    Reason.DNS_OWNER_UNKNOWN: DNS_CHECK,
    Reason.VPN_INTERFACE_NOT_FOUND: INTERFACE_CHECK,
}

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

# Reasons that are definite findings: their row gets a red LEAK badge.
LEAK_REASONS = {
    Reason.IPV4_ISP,
    Reason.IPV4_MOBILE,
    Reason.NO_VPN,
    Reason.IPV6_ISP,
    Reason.IPV6_MOBILE,
    Reason.DNS_RESOLVER_ISP,
    Reason.DNS_RESOLVER_MOBILE,
}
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
# Label and badge never shrink, so a long value can't hide them.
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
) -> None:
    """Print the full report for one run to `console`."""
    by_name = {result.name: result for result in results}

    console.print()
    console.print(_indent(_headline(verdict)))
    console.print()

    # Label, value and badge never wrap; only the note column does, so the
    # columns stay lined up on a narrow terminal.
    table = Table.grid(padding=(0, GAP))
    # The value column has a fixed maximum, so a long value (a login URL, a
    # holder name) is cut with "…" instead of squeezing the label and badge
    # columns, which would hide the badges.
    table.add_column(no_wrap=True, min_width=LABEL_WIDTH)  # label
    table.add_column(no_wrap=True, max_width=VALUE_WIDTH, overflow="ellipsis")
    table.add_column(no_wrap=True, min_width=BADGE_WIDTH)  # badge
    table.add_column()  # note
    for name, label in ROWS.items():
        check = by_name.get(name, CheckResult(name=name, status=Status.UNAVAILABLE))
        table.add_row(
            Text(label),
            Text(_value_text(check)),
            *_badge_and_note(check, verdict),
        )
    console.print(_indent(table))

    # DNS is the last row, so this lands right under it, lined up with the
    # value column. Printed outside the table so its width can't stretch it.
    if resolvers:
        value_column = INDENT + max(len(label) for label in ROWS.values()) + GAP
        console.print(_indent(_resolvers_line(resolvers), value_column))

    fix = _fix(verdict)
    if fix:
        console.print()
        console.print(_indent(Text(fix)))
    console.print()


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
            rows = {REASON_ROW[r] for r in verdict.reasons}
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
    return Text(f"{verdict.verdict}: {summary}", style=VERDICT_STYLE[verdict.verdict])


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
    reasons = [r for r in verdict.reasons if REASON_ROW[r] == check.name]
    note = "; ".join(REASON_TEXT[r] for r in reasons)

    if verdict.verdict is Verdict.LOG_IN_FIRST and check.name != CAPTIVE_PORTAL_CHECK:
        badge = "not trusted"  # behind a portal the other checks mean little
    elif any(r in LEAK_REASONS for r in reasons):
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
            rows = {REASON_ROW[r] for r in verdict.reasons}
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
