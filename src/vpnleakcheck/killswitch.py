"""The kill-switch test: does traffic still get out when the VPN is disconnected?

This module only judges what was seen; it makes no requests (those are in
killswitch_poll.py) and asks no questions. The caller records the address with
the VPN on, polls while it is off, and checks whether the VPN's address comes
back.

A false PASS is the worst answer here, because failed requests also happen when
the Wi-Fi drops. PASS therefore needs every poll blocked AND the VPN's address
back afterwards, which shows the network itself was up.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address, ip_network

from vpnleakcheck.baseline import Baseline, Refused, compare
from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.checks.interfaces import INTERFACE_CHECK
from vpnleakcheck.checks.ownership import Providers
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK, SAME_NETWORK_PREFIX
from vpnleakcheck.result import CheckResult, Classification, Owner, Status


class Outcome(StrEnum):
    PASS = "PASS"  # traffic was blocked
    FAIL = "FAIL"  # an address that isn't the VPN's got out
    INCONCLUSIVE = "INCONCLUSIVE"  # nothing was proven either way


class Why(StrEnum):
    """What decided the outcome."""

    BLOCKED = "blocked"
    EXPOSED = "exposed"
    NO_POLLS = "no_polls"
    VPN_STILL_SEEN = "vpn_still_seen"  # never disconnected, or reconnected itself
    UNREADABLE_ANSWER = "unreadable_answer"  # something answered, but not an IP
    VPN_NOT_BACK = "vpn_not_back"


@dataclass(frozen=True)
class VpnIdentity:
    """What the VPN looked like while it was on: IPv4 and, if any, IPv6."""

    addresses: tuple[str, ...]
    asns: frozenset[int] = frozenset()


@dataclass(frozen=True)
class Poll:
    """One request made while the VPN was supposed to be off.

    No address and not `unreadable` means the request failed: blocked.
    `unreadable` means a reply arrived without an address in it, so something
    got through.
    """

    address: str | None = None
    asn: int | None = None  # None if not looked up, or the lookup failed
    unreadable: bool = False
    owner: Owner | None = None  # for display


@dataclass(frozen=True)
class KillSwitchResult:
    outcome: Outcome
    why: Why
    exposed: tuple[Poll, ...] = ()  # one per exposed address, in the order seen


# An address of these classes is the user's own network, not a VPN.
_REAL_NETWORK = (Classification.ISP_RESIDENTIAL, Classification.MOBILE)
_VPN_LIKE = (Classification.VPN_HOSTING, Classification.PUBLIC_DNS)


def vpn_identity(
    results: Iterable[CheckResult],
    baselines: Mapping[str, Baseline] | None = None,
    providers: Providers | None = None,
) -> VpnIdentity:
    """What to treat as "the VPN", from one normal run made with it on.

    Raises Refused if the VPN doesn't seem to be on: recording the real network
    as the VPN would turn a leak into "still on the VPN". An IPv6 address that
    looks like the real network's is left out, so the test will report it.
    """
    results = tuple(results)
    by_name = {result.name: result for result in results}

    def get(name: str) -> CheckResult:
        return by_name.get(name, CheckResult(name=name, status=Status.UNAVAILABLE))

    home = {match.check for match in compare(results, baselines or {}, providers)}
    ipv4, ipv6 = get(IPV4_CHECK), get(IPV6_CHECK)

    if get(CAPTIVE_PORTAL_CHECK).status is Status.WARNING:
        raise Refused("This Wi-Fi wants you to log in first. Log in, then try again.")
    if ipv4.value is None or ipv4.status is not Status.OK:
        raise Refused("Couldn't get one clear IPv4 address. Try again.")
    if ipv4.classification in _REAL_NETWORK or IPV4_CHECK in home:
        raise Refused(
            "Websites see your real network, not a VPN. Connect your VPN first."
        )
    if not get(INTERFACE_CHECK).value and ipv4.classification not in _VPN_LIKE:
        raise Refused("No VPN seems to be on. Connect your VPN first.")

    used = [ipv4]
    real = ipv6.classification in _REAL_NETWORK or IPV6_CHECK in home
    if ipv6.value and not real:
        used.append(ipv6)
    return VpnIdentity(
        addresses=tuple(check.value for check in used if check.value),
        asns=frozenset(
            check.owner.asn
            for check in used
            if check.owner and check.owner.asn is not None
        ),
    )


def in_vpn_network(address: str, vpn: VpnIdentity) -> bool:
    """Is `address` in the same /24 (IPv6 /64) as one recorded with the VPN on?

    Not an exact match: some VPNs give each destination its own exit address.
    """
    ip = ip_address(address)
    prefix = SAME_NETWORK_PREFIX[ip.version]
    network = ip_network(f"{ip}/{prefix}", strict=False)
    # An address of the other IP version is simply never "in" the network.
    return any(ip_address(seen) in network for seen in vpn.addresses)


def is_vpn(address: str, asn: int | None, vpn: VpnIdentity) -> bool:
    """Same network, or same owner (ASN) as the VPN.

    A different network with an unknown owner counts as not the VPN: a false
    alarm is better than a missed leak.
    """
    return in_vpn_network(address, vpn) or asn in vpn.asns


def judge(
    vpn: VpnIdentity, polls: Sequence[Poll], *, came_back: bool
) -> KillSwitchResult:
    """Decide the outcome. `came_back`: the VPN's address returned afterwards."""
    exposed: dict[str, Poll] = {}
    for poll in polls:
        if poll.address and not is_vpn(poll.address, poll.asn, vpn):
            exposed.setdefault(poll.address, poll)

    # One exposed address is proof, whatever the other polls or the reconnect did.
    if exposed:
        return KillSwitchResult(Outcome.FAIL, Why.EXPOSED, tuple(exposed.values()))

    if not polls:
        why = Why.NO_POLLS
    elif any(poll.address for poll in polls):
        why = Why.VPN_STILL_SEEN
    elif any(poll.unreadable for poll in polls):
        why = Why.UNREADABLE_ANSWER
    elif not came_back:
        why = Why.VPN_NOT_BACK
    else:
        return KillSwitchResult(Outcome.PASS, Why.BLOCKED)
    return KillSwitchResult(Outcome.INCONCLUSIVE, why)
