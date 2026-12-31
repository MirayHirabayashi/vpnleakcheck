"""Combine the check results into one verdict.

Pure logic: no network, no I/O. It reads only `CheckResult` fields and the list
of configured resolvers, so it never depends on how a check got its answer.

The spec's verdict rows overlap (an ISP-owned IPv4 *and* an ISP resolver fits
both NOT PROTECTED and LEAKING), so the rules run in a fixed order and the
first one that fires wins:

1. LOG IN FIRST   a captive portal is in the way, so nothing else is trusted
2. NOT PROTECTED  the IPv4 belongs to an ISP or mobile network, or there is no
                  VPN at all
3. LEAKING        a VPN is active, but IPv6 or DNS goes to an ISP or mobile
                  network
4. UNCERTAIN      something that could change the answer is unavailable,
                  unknown or conflicting
5. PROTECTED      everything answered and every answer is safe

A match with a saved baseline is a definite finding too, whatever the owner is
classed as: on the IPv4 it means NOT PROTECTED, on IPv6 or DNS with a VPN
active it means LEAKING.

A definite bad finding always beats "couldn't tell", and PROTECTED needs every
check to have answered: the cautious order.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address

from vpnleakcheck.baseline import Match
from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.checks.dns import DNS_CHECK
from vpnleakcheck.checks.interfaces import INTERFACE_CHECK
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.result import CheckResult, Classification, Status


class Verdict(StrEnum):
    """The one-line answer. Values are the text the report shows."""

    PROTECTED = "PROTECTED"
    LEAKING = "LEAKING"
    NOT_PROTECTED = "NOT PROTECTED"
    UNCERTAIN = "UNCERTAIN"
    LOG_IN_FIRST = "LOG IN FIRST"


class Reason(StrEnum):
    """Why the verdict came out as it did. Codes go into --json unchanged."""

    CAPTIVE_PORTAL = "captive_portal"
    # NOT PROTECTED
    IPV4_ISP = "ipv4_isp"
    IPV4_MOBILE = "ipv4_mobile"
    NO_VPN = "no_vpn"
    # LEAKING
    IPV6_ISP = "ipv6_isp"
    IPV6_MOBILE = "ipv6_mobile"
    DNS_RESOLVER_ISP = "dns_resolver_isp"
    DNS_RESOLVER_MOBILE = "dns_resolver_mobile"
    # UNCERTAIN
    VPN_INTERFACE_UNAVAILABLE = "vpn_interface_unavailable"
    IPV4_UNAVAILABLE = "ipv4_unavailable"
    IPV4_SERVICES_DISAGREE = "ipv4_services_disagree"
    IPV4_OWNER_UNKNOWN = "ipv4_owner_unknown"
    IPV6_UNAVAILABLE = "ipv6_unavailable"
    IPV6_SERVICES_DISAGREE = "ipv6_services_disagree"
    IPV6_OWNER_UNKNOWN = "ipv6_owner_unknown"
    DNS_UNAVAILABLE = "dns_unavailable"
    DNS_RESOLVER_SUSPICIOUS = "dns_resolver_suspicious"
    DNS_RESOLVER_PUBLIC = "dns_resolver_public"
    DNS_OWNER_UNKNOWN = "dns_owner_unknown"
    # Note only: never decides the verdict on its own.
    VPN_INTERFACE_NOT_FOUND = "vpn_interface_not_found"
    # Something matches a saved baseline (same values as baseline.MatchKind).
    BASELINE_MATCH_ASN = "baseline_match_asn"
    BASELINE_MATCH_IPV4 = "baseline_match_ipv4"
    BASELINE_MATCH_IPV6_PREFIX = "baseline_match_ipv6_prefix"
    BASELINE_MATCH_RESOLVER = "baseline_match_resolver"
    # PROTECTED, and compared with a baseline without any match.
    BASELINE_VERIFIED = "baseline_verified"


# Which check each reason is about. Shared by the report and --json.
REASON_CHECK: dict[Reason, str] = {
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

# Reasons that are definite findings: the check they are about is leaking.
LEAK_REASONS = {
    Reason.IPV4_ISP,
    Reason.IPV4_MOBILE,
    Reason.NO_VPN,
    Reason.IPV6_ISP,
    Reason.IPV6_MOBILE,
    Reason.DNS_RESOLVER_ISP,
    Reason.DNS_RESOLVER_MOBILE,
}


@dataclass(frozen=True)
class VerdictResult:
    """The verdict plus the reason codes that led to it."""

    verdict: Verdict
    reasons: tuple[Reason, ...] = ()
    # The baseline matches behind the verdict: which check, which network.
    matches: tuple[Match, ...] = ()


# Owners that mean "traffic leaves through a VPN". Public DNS counts for the
# IPs because Cloudflare WARP exits from Cloudflare's own network.
_VPN_LIKE = {Classification.VPN_HOSTING, Classification.PUBLIC_DNS}
_EXPOSED = {Classification.ISP_RESIDENTIAL, Classification.MOBILE}


def leaking_checks(result: VerdictResult) -> set[str]:
    """The checks this verdict blames: the report's LEAK badges and --json's "leak".

    A baseline reason code can belong to any of three checks, so for matches the
    check comes from the Match itself, not from REASON_CHECK.
    """
    blamed = {REASON_CHECK[r] for r in result.reasons if r in LEAK_REASONS}
    return blamed | {match.check for match in result.matches}


def decide(
    results: Iterable[CheckResult],
    resolvers: Sequence[ConfiguredResolver] = (),
    matches: Sequence[Match] | None = None,
) -> VerdictResult:
    """Turn the checks of one run into a verdict.

    A check that is missing from `results` counts as unavailable. `resolvers`
    are the DNS servers the system is configured to use; an empty list means
    unknown. `matches` is what `baseline.compare` found: None means there is
    no baseline to compare with, empty means nothing matched.
    """
    by_name = {result.name: result for result in results}

    def get(name: str) -> CheckResult:
        return by_name.get(name, CheckResult(name=name, status=Status.UNAVAILABLE))

    portal = get(CAPTIVE_PORTAL_CHECK)
    interface = get(INTERFACE_CHECK)
    ipv4 = get(IPV4_CHECK)
    ipv6 = get(IPV6_CHECK)
    dns = get(DNS_CHECK)

    # 1. Captive portal: the IP checks can't be trusted behind one (and IPv6
    #    can even look like "no route"), so stop here.
    if portal.status is Status.WARNING:
        return VerdictResult(Verdict.LOG_IN_FIRST, (Reason.CAPTIVE_PORTAL,))

    tunnel_up = interface.status is Status.OK and interface.value is not None
    tunnel_down = interface.status is Status.OK and interface.value is None
    ipv4_vpn = ipv4.classification in _VPN_LIKE
    # The IPv4 owner is the stronger signal: a VPN on a travel router, or a
    # Linux tunnel with a custom name, has no interface we recognise.
    vpn_active = tunnel_up or ipv4_vpn
    notes = (Reason.VPN_INTERFACE_NOT_FOUND,) if tunnel_down and ipv4_vpn else ()

    # 2. NOT PROTECTED: websites see the real network.
    offline = ipv4.status is Status.UNAVAILABLE
    if tunnel_down and not ipv4_vpn and offline:  # can't say
        return VerdictResult(Verdict.UNCERTAIN, (Reason.IPV4_UNAVAILABLE,))
    exposed: tuple[Reason, ...] = ()
    if ipv4.classification is Classification.ISP_RESIDENTIAL:
        exposed = (Reason.IPV4_ISP,)
    elif ipv4.classification is Classification.MOBILE:
        exposed = (Reason.IPV4_MOBILE,)
    elif tunnel_down and not ipv4_vpn:
        exposed = (Reason.NO_VPN,)
    # A home address is exposed even if its owner looks like a VPN or nobody.
    home, home_reasons = _matching(matches, IPV4_CHECK)
    if exposed or home:
        return VerdictResult(Verdict.NOT_PROTECTED, exposed + home_reasons, home)

    # 3. LEAKING: the VPN is on, but something goes around it.
    if vpn_active:
        home, home_reasons = _matching(matches, IPV6_CHECK, DNS_CHECK)
        leaks = _leaks(ipv6, dns) + home_reasons
        if leaks:
            return VerdictResult(Verdict.LEAKING, leaks + notes, home)

    # 4. UNCERTAIN: anything left that we couldn't confirm.
    doubts = _doubts(interface, ipv4, ipv6, dns, resolvers, vpn_active)
    if doubts:
        return VerdictResult(Verdict.UNCERTAIN, doubts + notes)

    # 5. PROTECTED. With a baseline, also say nothing matched it.
    verified = () if matches is None else (Reason.BASELINE_VERIFIED,)
    return VerdictResult(Verdict.PROTECTED, verified + notes)


def _matching(
    matches: Sequence[Match] | None, *checks: str
) -> tuple[tuple[Match, ...], tuple[Reason, ...]]:
    """The matches about these checks, and their reason codes without repeats."""
    found = tuple(m for m in matches or () if m.check in checks)
    return found, tuple(dict.fromkeys(Reason(m.kind) for m in found))


def _leaks(ipv6: CheckResult, dns: CheckResult) -> tuple[Reason, ...]:
    """Definite findings: IPv6 or DNS owned by an ISP or mobile network."""
    leaks: list[Reason] = []
    if ipv6.value is not None and ipv6.classification in _EXPOSED:
        leaks.append(
            Reason.IPV6_MOBILE
            if ipv6.classification is Classification.MOBILE
            else Reason.IPV6_ISP
        )
    if dns.value is not None and dns.classification in _EXPOSED:
        leaks.append(
            Reason.DNS_RESOLVER_MOBILE
            if dns.classification is Classification.MOBILE
            else Reason.DNS_RESOLVER_ISP
        )
    return tuple(leaks)


def _doubts(
    interface: CheckResult,
    ipv4: CheckResult,
    ipv6: CheckResult,
    dns: CheckResult,
    resolvers: Sequence[ConfiguredResolver],
    vpn_active: bool,
) -> tuple[Reason, ...]:
    """Everything that stops us from saying PROTECTED with confidence."""
    doubts: list[Reason] = []

    # The interface only matters if the IPv4 owner can't vouch for the VPN.
    if interface.status is not Status.OK and not vpn_active:
        doubts.append(Reason.VPN_INTERFACE_UNAVAILABLE)

    if ipv4.status is Status.UNAVAILABLE:
        doubts.append(Reason.IPV4_UNAVAILABLE)
    else:
        if ipv4.status is Status.WARNING:
            doubts.append(Reason.IPV4_SERVICES_DISAGREE)
        if ipv4.classification not in _VPN_LIKE:  # unknown, or no owner found
            doubts.append(Reason.IPV4_OWNER_UNKNOWN)

    # IPv6: "no route" (ok, value None) is the safe answer.
    if ipv6.status is Status.UNAVAILABLE:
        doubts.append(Reason.IPV6_UNAVAILABLE)
    elif ipv6.value is not None:
        if ipv6.status is Status.WARNING:
            doubts.append(Reason.IPV6_SERVICES_DISAGREE)
        if ipv6.classification not in _VPN_LIKE:
            doubts.append(Reason.IPV6_OWNER_UNKNOWN)

    if dns.status is Status.UNAVAILABLE:
        doubts.append(Reason.DNS_UNAVAILABLE)
    elif dns.status is Status.WARNING:  # private answer: network made it up
        doubts.append(Reason.DNS_RESOLVER_SUSPICIOUS)
    elif dns.classification is Classification.PUBLIC_DNS:
        # Through the tunnel or around it? The answer alone looks the same. It
        # is only trusted if it sits in the VPN's own network (Cloudflare WARP)
        # and nothing on the local network is configured to handle DNS.
        if not (_same_network(dns, ipv4) and _stays_off_lan(resolvers, interface)):
            doubts.append(Reason.DNS_RESOLVER_PUBLIC)
    elif dns.classification is not Classification.VPN_HOSTING and not (
        _same_network(dns, ipv4)
    ):
        doubts.append(Reason.DNS_OWNER_UNKNOWN)

    return tuple(doubts)


def _same_network(dns: CheckResult, ipv4: CheckResult) -> bool:
    """True if the resolver sits in the VPN's own network (same ASN)."""
    if ipv4.classification not in _VPN_LIKE:
        return False
    dns_asn = dns.owner.asn if dns.owner else None
    ipv4_asn = ipv4.owner.asn if ipv4.owner else None
    return dns_asn is not None and dns_asn == ipv4_asn


def _stays_off_lan(
    resolvers: Sequence[ConfiguredResolver], interface: CheckResult
) -> bool:
    """True if every configured resolver is this machine or inside the tunnel.

    A router such as 192.168.0.1 may forward queries outside the VPN. No
    configured resolvers means we don't know, so the answer is False.
    """
    tunnels = set(interface.value.split(", ")) if interface.value else set()
    return bool(resolvers) and all(
        ip_address(r.address).is_loopback or r.interface in tunnels for r in resolvers
    )
