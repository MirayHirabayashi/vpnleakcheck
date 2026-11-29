"""Tests for the VPN interface check.

Fake `stats` and `addrs` functions stand in for psutil, shaped like its
`net_if_stats()` and `net_if_addrs()` answers. The macOS fakes copy a real Mac
with no VPN running: six `utun`s up, each with only an `fe80::` address.
"""

import socket
from types import SimpleNamespace

import psutil

from vpnleakcheck.checks.interfaces import check_interfaces
from vpnleakcheck.result import CheckResult, Status

AF_LINK = psutil.AF_LINK  # MAC addresses


def addr(family: int, address: str) -> SimpleNamespace:
    return SimpleNamespace(family=family, address=address)


def v4(address: str) -> SimpleNamespace:
    return addr(socket.AF_INET, address)


def v6(address: str) -> SimpleNamespace:
    return addr(socket.AF_INET6, address)


# A Mac on Wi-Fi with no VPN: en0 has real addresses, the utuns only link-local.
MAC_NO_VPN = {
    "lo0": (True, [v4("127.0.0.1"), v6("::1"), v6("fe80::1%lo0")]),
    "en0": (
        True,
        [
            v4("10.48.79.161"),
            addr(AF_LINK, "92:00:50:7d:e3:bb"),
            v6("fe80::4d1:969a:3c5f:40dc%en0"),
            v6("2610:130:110:27:1cf2:e42a:2779:450b"),
        ],
    ),
    "gif0": (False, []),
    **{
        f"utun{i}": (True, [v6(f"fe80::a1ca:62bd:f6d:6e1{i}%utun{i}")])
        for i in range(6)
    },
}


def run(interfaces: dict[str, tuple[bool, list[SimpleNamespace]]]) -> CheckResult:
    """Run the check against fake interfaces: name -> (is up, addresses)."""
    stats = {name: SimpleNamespace(isup=up) for name, (up, _) in interfaces.items()}
    addrs = {name: found for name, (_, found) in interfaces.items()}
    return check_interfaces(stats=lambda: stats, addrs=lambda: addrs)


def test_macos_system_utuns_are_not_a_vpn() -> None:
    result = run(MAC_NO_VPN)

    assert result.name == "vpn_interface"
    assert result.status == Status.OK
    assert result.value is None
    assert "utun0, utun1, utun2, utun3, utun4, utun5 are up" in result.reason
    assert result.owner is None
    assert result.classification is None


def test_macos_vpn_utun_with_an_ipv4_address() -> None:
    result = run({**MAC_NO_VPN, "utun6": (True, [v4("10.8.0.2")])})

    assert result.status == Status.OK
    assert result.value == "utun6"
    assert result.reason == "VPN tunnel up: utun6 (10.8.0.2)"


def test_tunnel_with_only_a_routable_ipv6_address_counts() -> None:
    result = run({"utun3": (True, [v6("fe80::1%utun3"), v6("fd00:10:8::2")])})

    assert result.value == "utun3"
    assert "fd00:10:8::2" in result.reason


def test_ipv4_link_local_does_not_count() -> None:
    result = run({"tun0": (True, [v4("169.254.10.1")])})

    assert result.value is None
    assert "tun0 is up" in result.reason


def test_tunnel_that_is_down_is_ignored() -> None:
    result = run({"wg0": (False, [v4("10.64.1.5")])})

    assert result.value is None
    assert result.reason == "No VPN tunnel interface is up"


def test_non_vpn_names_are_ignored_even_with_addresses() -> None:
    result = run(
        {"en0": (True, [v4("192.168.1.20")]), "docker0": (True, [v4("172.17.0.1")])}
    )

    assert result.value is None
    assert result.reason == "No VPN tunnel interface is up"


def test_linux_vpn_names() -> None:
    names = ["tun0", "wg0", "wg0-mullvad", "ppp0", "ipsec0", "nordlynx", "proton0",
             "tailscale0"]  # fmt: skip
    result = run({name: (True, [v4(f"10.0.0.{i}")]) for i, name in enumerate(names)})

    # Sorted by name, joined in `value`.
    assert result.value == ", ".join(sorted(names))


def test_several_addresses_on_one_tunnel_are_all_listed() -> None:
    result = run(
        {"utun4": (True, [v4("10.8.0.2"), v6("fd00::2"), v6("fe80::2%utun4")])}
    )

    assert result.value == "utun4"
    assert result.reason == "VPN tunnel up: utun4 (10.8.0.2, fd00::2)"


def test_interface_missing_from_addrs_has_no_address() -> None:
    result = check_interfaces(
        stats=lambda: {"utun0": SimpleNamespace(isup=True)},
        addrs=lambda: {},
    )

    assert result.value is None


def test_psutil_error_is_unavailable() -> None:
    def broken() -> dict:
        raise psutil.AccessDenied()

    result = check_interfaces(stats=broken)

    assert result.status == Status.UNAVAILABLE
    assert result.value is None
    assert "Couldn't read" in result.reason


def test_os_error_is_unavailable() -> None:
    def broken() -> dict:
        raise OSError("no such device")

    result = check_interfaces(addrs=broken)

    assert result.status == Status.UNAVAILABLE


def test_real_psutil_runs_without_crashing() -> None:
    """Reads this machine's interfaces (local only, no network)."""
    result = check_interfaces()

    assert result.status in (Status.OK, Status.UNAVAILABLE)
