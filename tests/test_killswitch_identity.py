"""Tests for what gets recorded as "the VPN". All values are made up."""

import pytest

from vpnleakcheck.baseline import Baseline, Refused
from vpnleakcheck.killswitch import VpnIdentity, vpn_identity
from vpnleakcheck.result import CheckResult, Classification, Owner, Status

V4, V6 = "8.8.8.8", "2a02:8109:b6c0:1d00::1"
VPN = Classification.VPN_HOSTING
ISP = Classification.ISP_RESIDENTIAL
UNKNOWN = Classification.UNKNOWN


def address(
    name: str,
    value: str | None = V4,
    classification: Classification = VPN,
    asn: int = 64500,
) -> CheckResult:
    return CheckResult(
        name, Status.OK, value, Owner(asn=asn), classification=classification
    )


def interface(value: str | None = "utun4") -> CheckResult:
    return CheckResult("vpn_interface", Status.OK, value)


def test_records_both_addresses_and_their_owners() -> None:
    results = [interface(), address("ipv4"), address("ipv6", V6, asn=64502)]

    assert vpn_identity(results) == VpnIdentity((V4, V6), frozenset({64500, 64502}))


def test_an_isp_ipv6_is_not_part_of_the_vpn() -> None:
    results = [interface(), address("ipv4"), address("ipv6", V6, ISP, 64501)]

    assert vpn_identity(results) == VpnIdentity((V4,), frozenset({64500}))


def test_a_tunnel_vouches_for_an_unknown_owner() -> None:
    results = [interface(), address("ipv4", classification=UNKNOWN)]

    assert vpn_identity(results).addresses == (V4,)


def test_a_vpn_owner_vouches_without_a_tunnel() -> None:
    assert vpn_identity([interface(None), address("ipv4")]).addresses == (V4,)


@pytest.mark.parametrize(
    "results",
    [
        [interface(), address("ipv4", classification=ISP)],  # split tunnel
        [interface(None), address("ipv4", classification=UNKNOWN)],
        [interface(), address("ipv4", None)],
        [interface(), CheckResult("ipv4", Status.WARNING, V4)],
        [
            interface(),
            address("ipv4"),
            CheckResult("captive_portal", Status.WARNING),
        ],
    ],
    ids=["isp", "no-vpn", "no-ipv4", "disagree", "portal"],
)
def test_refuses_when_the_vpn_is_not_clearly_on(results: list[CheckResult]) -> None:
    with pytest.raises(Refused):
        vpn_identity(results)


def test_refuses_an_address_saved_as_home() -> None:
    home = Baseline(saved="2026-12-31", ipv4=V4, asn=64500)

    with pytest.raises(Refused):
        vpn_identity([interface(), address("ipv4")], {"home": home})
