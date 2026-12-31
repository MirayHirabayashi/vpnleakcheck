"""The kill-switch test: does traffic still get out when the VPN is disconnected?

This module only judges what was seen; it makes no requests and asks no
questions. The caller records the address with the VPN on, polls while it is
off, and checks whether the VPN's address comes back.

A false PASS is the worst answer here, because failed requests also happen when
the Wi-Fi drops. PASS therefore needs every poll blocked AND the VPN's address
back afterwards, which shows the network itself was up.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address, ip_network

from vpnleakcheck.checks.public_ip import SAME_NETWORK_PREFIX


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


@dataclass(frozen=True)
class KillSwitchResult:
    outcome: Outcome
    why: Why
    exposed: tuple[Poll, ...] = ()  # one per exposed address, in the order seen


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
