"""Tests for the kill-switch decision. All addresses and ASNs are made up."""

import pytest

from vpnleakcheck.killswitch import Outcome, Poll, VpnIdentity, Why, is_vpn, judge

VPN = VpnIdentity(
    addresses=("8.8.8.8", "2a02:8109:b6c0:1d00::1"), asns=frozenset({64500})
)
BLOCKED = Poll()
STILL_VPN = Poll("8.8.8.8", 64500)
HOME = Poll("9.9.9.9", 64501)
HOME_V6 = Poll("2a00:1450:4001:800::1", 64501)


@pytest.mark.parametrize(
    ("polls", "came_back", "outcome", "why"),
    [
        ([BLOCKED] * 10, True, Outcome.PASS, Why.BLOCKED),
        ([BLOCKED] * 10, False, Outcome.INCONCLUSIVE, Why.VPN_NOT_BACK),
        ([], True, Outcome.INCONCLUSIVE, Why.NO_POLLS),
        ([STILL_VPN] * 10, True, Outcome.INCONCLUSIVE, Why.VPN_STILL_SEEN),
        ([BLOCKED, STILL_VPN], True, Outcome.INCONCLUSIVE, Why.VPN_STILL_SEEN),
        (
            [BLOCKED, Poll(unreadable=True)],
            True,
            Outcome.INCONCLUSIVE,
            Why.UNREADABLE_ANSWER,
        ),
        ([BLOCKED] * 9 + [HOME], True, Outcome.FAIL, Why.EXPOSED),
        ([STILL_VPN, HOME], False, Outcome.FAIL, Why.EXPOSED),
        # IPv4 blocked, IPv6 gets out: the case IPv4 alone would miss.
        ([BLOCKED, HOME_V6], True, Outcome.FAIL, Why.EXPOSED),
    ],
)
def test_judge(polls: list[Poll], came_back: bool, outcome: Outcome, why: Why) -> None:
    result = judge(VPN, polls, came_back=came_back)

    assert (result.outcome, result.why) == (outcome, why)


def test_each_exposed_address_is_listed_once() -> None:
    result = judge(VPN, [HOME, HOME, HOME_V6, BLOCKED], came_back=True)

    assert result.exposed == (HOME, HOME_V6)


@pytest.mark.parametrize(
    ("address", "asn", "expected"),
    [
        ("8.8.8.200", None, True),  # same /24
        ("2a02:8109:b6c0:1d00:ffff::2", None, True),  # same /64
        ("8.8.4.4", 64500, True),  # other network, same owner
        ("8.8.4.4", 64501, False),
        ("8.8.4.4", None, False),  # owner unknown: assume exposed
        ("2a02:8109:b6c0:1d01::1", None, False),  # next /64
    ],
)
def test_is_vpn(address: str, asn: int | None, expected: bool) -> None:
    assert is_vpn(address, asn, VPN) is expected


def test_an_unknown_owner_never_matches_a_vpn_without_asns() -> None:
    assert not is_vpn("9.9.9.9", None, VpnIdentity(("8.8.8.8",)))
