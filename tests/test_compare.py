"""Tests for matching a run against saved baselines. All values are made up."""

import pytest

from vpnleakcheck.baseline import Baseline, Match, MatchKind, compare
from vpnleakcheck.result import CheckResult, Classification, Owner, Status

HOME_ASN = 64500
OTHER_ASN = 64501
GOOGLE_ASN = 15169  # built in as public DNS

HOME = Baseline(
    saved="2026-12-30",
    ipv4="8.8.8.8",
    asn=HOME_ASN,
    ipv6_prefix="2a02:8109:b6c0:1d00::/64",
    resolver="45.67.89.53",
    resolver_asn=HOME_ASN,
)


def check(
    name: str,
    value: str,
    asn: int | None = OTHER_ASN,
    cls: Classification | None = None,
    status: Status = Status.OK,
) -> CheckResult:
    owner = Owner(asn=asn) if asn else None
    return CheckResult(name, status, value, owner, cls)


def kinds(*results: CheckResult, saved: Baseline = HOME) -> list[MatchKind]:
    return [m.kind for m in compare(results, {"home": saved})]


def test_nothing_in_common() -> None:
    assert (
        kinds(
            check("ipv4", "9.9.9.9"),
            check("ipv6", "2a02:8109:b6c0:1d01::1"),
            check("dns", "45.67.89.54"),
        )
        == []
    )


def test_no_baselines_or_no_values_match_nothing() -> None:
    assert compare([check("ipv4", "8.8.8.8")], {}) == ()
    assert kinds(CheckResult("ipv4", Status.UNAVAILABLE)) == []


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (check("ipv4", "8.8.8.8", None), [MatchKind.IPV4]),
        (check("ipv4", "9.9.9.9", HOME_ASN), [MatchKind.ASN]),
        # A different device on the home network: same /64.
        (check("ipv6", "2a02:8109:b6c0:1d00::99"), [MatchKind.IPV6_PREFIX]),
        (check("ipv6", "2a02:8109:ffff::1", HOME_ASN), [MatchKind.ASN]),
        (check("dns", "45.67.89.53", None), [MatchKind.RESOLVER]),
        (check("dns", "45.67.89.99", HOME_ASN), [MatchKind.ASN]),
    ],
)
def test_each_signal(result: CheckResult, expected: list[MatchKind]) -> None:
    assert kinds(result) == expected


@pytest.mark.parametrize(
    ("result", "saved_asn"),
    [
        (check("dns", "45.67.89.53", cls=Classification.PUBLIC_DNS), HOME_ASN),
        # The owner lookup failed now, but the baseline knows it is public.
        (check("dns", "45.67.89.53", None), GOOGLE_ASN),
        # Nobody knows who owns it, so it might be public.
        (check("dns", "45.67.89.53", None), None),
        # The network made the answer up.
        (check("dns", "45.67.89.53", status=Status.WARNING), HOME_ASN),
    ],
)
def test_resolver_that_must_not_count(
    result: CheckResult, saved_asn: int | None
) -> None:
    saved = Baseline(
        saved="2026-12-30",
        ipv4="8.8.8.8",
        asn=HOME_ASN,
        resolver="45.67.89.53",
        resolver_asn=saved_asn,
    )

    assert kinds(result, saved=saved) == []


def test_ipv6_resolver_is_compared_by_prefix() -> None:
    saved = Baseline(
        saved="2026-12-30",
        ipv4="8.8.8.8",
        asn=HOME_ASN,
        resolver="2a02:8109:b6c0:1d00::/64",
        resolver_asn=HOME_ASN,
    )

    result = check("dns", "2a02:8109:b6c0:1d00::53", None)

    assert kinds(result, saved=saved) == [MatchKind.RESOLVER]


def test_every_baseline_is_checked_and_named() -> None:
    hotspot = Baseline(saved="2026-12-30", ipv4="9.9.9.9", asn=OTHER_ASN)

    matches = compare(
        [check("ipv4", "9.9.9.9", None)], {"home": HOME, "hotspot": hotspot}
    )

    assert matches == (Match(MatchKind.IPV4, "ipv4", "hotspot"),)
