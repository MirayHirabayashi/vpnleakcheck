"""VPN interface check: is a VPN tunnel up on this machine?

A VPN client creates a virtual "tunnel" interface. The operating system routes
traffic into it, and the VPN app encrypts that traffic and sends it out over
the real interface (en0, wlan0). So a tunnel that is up is the local sign that
a VPN is connected.

A name alone isn't enough. macOS creates several `utun` interfaces for its own
services (iCloud, Continuity, ...) that are up even with no VPN running. Every
interface gets an automatic link-local address (`fe80::`, or IPv4
`169.254.x.x`), but only a real VPN assigns its tunnel a routable address (e.g.
`10.8.0.2`, `100.64.0.5`, or a non-`fe80` IPv6 address). So a tunnel counts
only if its name looks like a VPN, it is up, and it has such an address.

This check only reports what it sees. Whether "no tunnel" means "not
protected" (a VPN can also run on the router) is decided by the verdict.

Read-only: psutil just lists interfaces. Nothing is changed, no root needed.

Platform notes:
- macOS: tunnels are `utun*` (WireGuard, IKEv2, OpenVPN apps alike), plus
  `ipsec*` and `ppp*` for the built-in VPN types.
- Linux: names are free-form. We know `tun*`, `wg*` (incl. `wg0-mullvad`),
  `ppp*`, `ipsec*`, and a few app names (`nordlynx`, `proton*`, `tailscale*`).
  A tunnel with any other name is missed here; the IPv4 ownership check still
  sees a working VPN.
"""

import ipaddress
import re
import socket
from collections.abc import Callable, Mapping, Sequence
from typing import Protocol

import psutil

from vpnleakcheck.result import CheckResult, Status

INTERFACE_CHECK = "vpn_interface"

# Names that VPN tunnels use. The first five are from the spec; the rest are
# Linux VPN apps that pick their own names.
VPN_NAME = re.compile(r"^(utun|wg|tun|ppp|ipsec|nordlynx|proton|tailscale)")


class _Stats(Protocol):
    """What we read from one `psutil.net_if_stats()` entry."""

    isup: bool


class _Address(Protocol):
    """What we read from one `psutil.net_if_addrs()` entry."""

    family: int
    address: str


def _routable(item: _Address) -> str | None:
    """The address, if it is a real (not automatic link-local) IP; else None."""
    if item.family not in (socket.AF_INET, socket.AF_INET6):
        return None  # e.g. a MAC address (AF_LINK)
    try:
        # IPv6 link-local addresses carry the interface: "fe80::1%utun0".
        address = ipaddress.ip_address(item.address.split("%", 1)[0])
    except ValueError:
        return None
    if address.is_link_local or address.is_loopback or address.is_unspecified:
        return None
    return str(address)


def check_interfaces(
    stats: Callable[[], Mapping[str, _Stats]] = psutil.net_if_stats,
    addrs: Callable[[], Mapping[str, Sequence[_Address]]] = psutil.net_if_addrs,
) -> CheckResult:
    """Report which VPN tunnel interfaces are up.

    `ok` with `value` = the tunnel names (e.g. "utun4" or "utun4, wg0"): found.
    `ok` with `value=None`: no tunnel is up.
    `unavailable`: the interfaces couldn't be read.

    `stats` and `addrs` exist so tests can pass fakes instead of psutil.
    """
    try:
        all_stats = stats()
        all_addrs = addrs()
    except (OSError, psutil.Error):
        return CheckResult(
            name=INTERFACE_CHECK,
            status=Status.UNAVAILABLE,
            reason="Couldn't read this machine's network interfaces",
        )

    tunnels: dict[str, list[str]] = {}
    ignored: list[str] = []  # VPN-like names that are up with no real address
    for name in sorted(all_stats):
        if not VPN_NAME.match(name) or not all_stats[name].isup:
            continue
        addresses = [a for item in all_addrs.get(name, []) if (a := _routable(item))]
        if addresses:
            tunnels[name] = addresses
        else:
            ignored.append(name)

    if not tunnels:
        reason = "No VPN tunnel interface is up"
        if ignored:
            reason += (
                f" ({', '.join(ignored)} {'is' if len(ignored) == 1 else 'are'} "
                "up, but only with automatic link-local addresses: system "
                "interfaces, not a VPN)"
            )
        return CheckResult(name=INTERFACE_CHECK, status=Status.OK, reason=reason)

    details = ", ".join(f"{name} ({', '.join(a)})" for name, a in tunnels.items())
    return CheckResult(
        name=INTERFACE_CHECK,
        status=Status.OK,
        value=", ".join(tunnels),
        reason=f"VPN tunnel up: {details}",
    )
