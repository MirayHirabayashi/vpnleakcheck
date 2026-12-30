"""Tests for turning a run's results into a baseline. All values are made up."""

from dataclasses import replace
from datetime import date

import pytest

from vpnleakcheck.baseline import Baseline, Refused, fingerprint
from vpnleakcheck.result import CheckResult, Classification, Owner, Status

TODAY = date(2026, 12, 30)
ISP = Owner(org="EXAMPLE-ISP - Example ISP", asn=64500, country="NL")

# A home network with the VPN off.
AT_HOME = {
    "vpn_interface": CheckResult("vpn_interface", Status.OK),
    "captive_portal": CheckResult("captive_portal", Status.OK),
    "ipv4": CheckResult(
        "ipv4", Status.OK, "8.8.8.8", ISP, Classification.ISP_RESIDENTIAL
    ),
    "ipv6": CheckResult("ipv6", Status.OK, "2a02:8109:b6c0:1d00::42", ISP),
    "dns": CheckResult("dns", Status.OK, "8.8.4.4", ISP),
}


def run_with(force: bool = False, **changed: CheckResult) -> Baseline:
    return fingerprint((AT_HOME | changed).values(), TODAY, force=force)


def changed(name: str, **values: object) -> dict[str, CheckResult]:
    return {name: replace(AT_HOME[name], **values)}


def test_home_network_becomes_a_baseline() -> None:
    assert run_with() == Baseline(
        saved="2026-12-30",
        ipv4="8.8.8.8",
        asn=64500,
        org="EXAMPLE-ISP - Example ISP",
        country="NL",
        ipv6_prefix="2a02:8109:b6c0:1d00::/64",
        resolver="8.8.4.4",
        resolver_asn=64500,
    )


@pytest.mark.parametrize(
    "change",
    [
        changed("ipv6", value=None, owner=None),
        changed("ipv6", status=Status.UNAVAILABLE, value=None),
        changed("ipv6", status=Status.WARNING),
    ],
)
def test_ipv6_is_optional(change: dict) -> None:
    assert run_with(**change).ipv6_prefix is None


@pytest.mark.parametrize(
    "change",
    [
        changed("dns", status=Status.UNAVAILABLE, value=None),
        changed("dns", status=Status.WARNING, value="10.0.0.1"),
    ],
)
def test_resolver_is_optional(change: dict) -> None:
    found = run_with(**change)

    assert (found.resolver, found.resolver_asn) == (None, None)


def test_ipv6_resolver_is_cut_to_64_bits() -> None:
    found = run_with(**changed("dns", value="2a02:8109:b6c0:1d00::53", owner=None))

    assert found.resolver == "2a02:8109:b6c0:1d00::/64"
    assert found.resolver_asn is None


@pytest.mark.parametrize(
    "change",
    [
        changed("vpn_interface", value="utun4"),
        changed("vpn_interface", status=Status.UNAVAILABLE),
        changed("ipv4", classification=Classification.VPN_HOSTING),
        changed("ipv4", classification=Classification.PUBLIC_DNS),
    ],
)
def test_vpn_signs_refuse_unless_forced(change: dict) -> None:
    with pytest.raises(Refused, match="--force"):
        run_with(**change)

    assert run_with(force=True, **change).asn == 64500


@pytest.mark.parametrize(
    "change",
    [
        changed("captive_portal", status=Status.WARNING),
        changed("ipv4", status=Status.UNAVAILABLE, value=None, owner=None),
        changed("ipv4", status=Status.WARNING),
        changed("ipv4", owner=None),
        changed("ipv4", owner=Owner(country="NL")),
    ],
)
def test_force_does_not_skip_missing_or_untrusted_data(change: dict) -> None:
    with pytest.raises(Refused):
        run_with(force=True, **change)
