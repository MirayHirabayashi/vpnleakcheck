"""Table-driven tests for verdict.py: one row per verdict rule.

Pure logic, no network. Each case starts from a run that is fully PROTECTED
and changes only the checks that matter for that row, so every row shows
exactly which signal moved the verdict. ASNs come from the documentation range
64496-64511; addresses are made-up global ones (documentation ranges are
rejected by the checks themselves).
"""

import pytest

from vpnleakcheck.baseline import Match, MatchKind
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult, decide

VPN_ASN = 64500
ISP_ASN = 64501
OTHER_ASN = 64502

C = Classification


# ------------------------------------------------------------ builders ------


def interface(names: str | None = "utun4", status: Status = Status.OK) -> CheckResult:
    return CheckResult(name="vpn_interface", status=status, value=names)


def ipv4(
    cls: Classification | None = C.VPN_HOSTING,
    asn: int | None = VPN_ASN,
    status: Status = Status.OK,
) -> CheckResult:
    if status is Status.UNAVAILABLE:
        return CheckResult(name="ipv4", status=status)
    owner = Owner(org="Example", asn=asn, country="NL") if cls else None
    return CheckResult(
        name="ipv4",
        status=status,
        value="45.67.89.10",
        owner=owner,
        classification=cls,
    )


def ipv6(
    cls: Classification | None = None,
    found: bool = False,
    status: Status = Status.OK,
) -> CheckResult:
    """Default: no IPv6 route (the safe answer)."""
    if status is Status.UNAVAILABLE or not found:
        return CheckResult(name="ipv6", status=status)
    owner = Owner(org="Example", asn=OTHER_ASN) if cls else None
    return CheckResult(
        name="ipv6",
        status=status,
        value="2a01:4f8::1",
        owner=owner,
        classification=cls,
    )


def dns(
    cls: Classification | None = C.VPN_HOSTING,
    asn: int | None = VPN_ASN,
    status: Status = Status.OK,
) -> CheckResult:
    if status is Status.UNAVAILABLE:
        return CheckResult(name="dns", status=status)
    if status is Status.WARNING:  # private answer: no owner looked up
        return CheckResult(name="dns", status=status, value="192.168.1.1")
    owner = Owner(org="Example", asn=asn) if cls else None
    return CheckResult(
        name="dns",
        status=status,
        value="45.67.89.53",
        owner=owner,
        classification=cls,
    )


def portal(found: bool = False) -> CheckResult:
    if found:
        return CheckResult(
            name="captive_portal",
            status=Status.WARNING,
            value="http://login.example/",
        )
    return CheckResult(name="captive_portal", status=Status.OK)


def run(**overrides: CheckResult) -> list[CheckResult]:
    """A fully PROTECTED run, with some checks replaced."""
    checks = {
        "vpn_interface": interface(),
        "ipv4": ipv4(),
        "ipv6": ipv6(),
        "dns": dns(),
        "captive_portal": portal(),
    }
    checks.update(overrides)
    return list(checks.values())


R = Reason
V = Verdict

# (id, checks, expected verdict, expected reasons)
CASES = [
    # ---- PROTECTED ----------------------------------------------------------
    ("protected", run(), V.PROTECTED, ()),
    (
        "protected: ipv6 tunnelled through the vpn",
        run(ipv6=ipv6(C.VPN_HOSTING, found=True)),
        V.PROTECTED,
        (),
    ),
    (
        "protected: resolver unknown but in the vpn's own asn",
        run(dns=dns(C.UNKNOWN, asn=VPN_ASN)),
        V.PROTECTED,
        (),
    ),
    (
        "protected: cloudflare warp (ipv4 is public-dns)",
        run(ipv4=ipv4(C.PUBLIC_DNS), dns=dns(C.VPN_HOSTING, asn=OTHER_ASN)),
        V.PROTECTED,
        (),
    ),
    (
        "protected: router vpn, no local interface",
        run(vpn_interface=interface(None)),
        V.PROTECTED,
        (R.VPN_INTERFACE_NOT_FOUND,),
    ),
    (
        "protected: interface check failed, ipv4 owner vouches",
        run(vpn_interface=interface(None, Status.UNAVAILABLE)),
        V.PROTECTED,
        (),
    ),
    # ---- LOG IN FIRST -------------------------------------------------------
    (
        "portal wins over everything",
        run(captive_portal=portal(found=True), ipv4=ipv4(C.ISP_RESIDENTIAL)),
        V.LOG_IN_FIRST,
        (R.CAPTIVE_PORTAL,),
    ),
    # ---- NOT PROTECTED ------------------------------------------------------
    (
        "ipv4 isp",
        run(ipv4=ipv4(C.ISP_RESIDENTIAL, ISP_ASN)),
        V.NOT_PROTECTED,
        (R.IPV4_ISP,),
    ),
    (
        "ipv4 mobile",
        run(ipv4=ipv4(C.MOBILE, ISP_ASN)),
        V.NOT_PROTECTED,
        (R.IPV4_MOBILE,),
    ),
    (
        "ipv4 isp beats a dns leak",
        run(ipv4=ipv4(C.ISP_RESIDENTIAL, ISP_ASN), dns=dns(C.ISP_RESIDENTIAL)),
        V.NOT_PROTECTED,
        (R.IPV4_ISP,),
    ),
    (
        "no interface, ipv4 owner unknown",
        run(vpn_interface=interface(None), ipv4=ipv4(C.UNKNOWN)),
        V.NOT_PROTECTED,
        (R.NO_VPN,),
    ),
    (
        "no interface, ipv4 owner lookup failed",
        run(vpn_interface=interface(None), ipv4=ipv4(None)),
        V.NOT_PROTECTED,
        (R.NO_VPN,),
    ),
    # ---- LEAKING ------------------------------------------------------------
    (
        "dns resolver isp",
        run(dns=dns(C.ISP_RESIDENTIAL, ISP_ASN)),
        V.LEAKING,
        (R.DNS_RESOLVER_ISP,),
    ),
    (
        "dns resolver mobile",
        run(dns=dns(C.MOBILE, ISP_ASN)),
        V.LEAKING,
        (R.DNS_RESOLVER_MOBILE,),
    ),
    (
        "ipv6 isp",
        run(ipv6=ipv6(C.ISP_RESIDENTIAL, found=True)),
        V.LEAKING,
        (R.IPV6_ISP,),
    ),
    (
        "ipv6 mobile",
        run(ipv6=ipv6(C.MOBILE, found=True)),
        V.LEAKING,
        (R.IPV6_MOBILE,),
    ),
    (
        "ipv6 and dns both leak",
        run(
            ipv6=ipv6(C.ISP_RESIDENTIAL, found=True),
            dns=dns(C.ISP_RESIDENTIAL, ISP_ASN),
        ),
        V.LEAKING,
        (R.IPV6_ISP, R.DNS_RESOLVER_ISP),
    ),
    (
        "leak still reported when another check failed",
        run(dns=dns(C.ISP_RESIDENTIAL, ISP_ASN), ipv6=ipv6(status=Status.UNAVAILABLE)),
        V.LEAKING,
        (R.DNS_RESOLVER_ISP,),
    ),
    (
        "router vpn with a dns leak",
        run(vpn_interface=interface(None), dns=dns(C.ISP_RESIDENTIAL, ISP_ASN)),
        V.LEAKING,
        (R.DNS_RESOLVER_ISP, R.VPN_INTERFACE_NOT_FOUND),
    ),
    (
        "tunnel up, ipv4 owner unknown, dns isp",
        run(ipv4=ipv4(C.UNKNOWN), dns=dns(C.ISP_RESIDENTIAL, ISP_ASN)),
        V.LEAKING,
        (R.DNS_RESOLVER_ISP,),
    ),
    # ---- UNCERTAIN ----------------------------------------------------------
    (
        "offline: everything unavailable",
        run(
            vpn_interface=interface(None),
            ipv4=ipv4(status=Status.UNAVAILABLE),
            ipv6=ipv6(status=Status.UNAVAILABLE),
            dns=dns(status=Status.UNAVAILABLE),
        ),
        V.UNCERTAIN,
        (R.IPV4_UNAVAILABLE,),
    ),
    (
        "ipv4 unavailable with tunnel up",
        run(ipv4=ipv4(status=Status.UNAVAILABLE)),
        V.UNCERTAIN,
        (R.IPV4_UNAVAILABLE,),
    ),
    (
        "ipv4 services disagree",
        run(ipv4=ipv4(status=Status.WARNING)),
        V.UNCERTAIN,
        (R.IPV4_SERVICES_DISAGREE,),
    ),
    (
        "ipv4 owner unknown",
        run(ipv4=ipv4(C.UNKNOWN), dns=dns(C.VPN_HOSTING, OTHER_ASN)),
        V.UNCERTAIN,
        (R.IPV4_OWNER_UNKNOWN,),
    ),
    (
        "ipv6 unavailable",
        run(ipv6=ipv6(status=Status.UNAVAILABLE)),
        V.UNCERTAIN,
        (R.IPV6_UNAVAILABLE,),
    ),
    (
        "ipv6 found, owner lookup failed",
        run(ipv6=ipv6(None, found=True)),
        V.UNCERTAIN,
        (R.IPV6_OWNER_UNKNOWN,),
    ),
    (
        "ipv6 services disagree",
        run(ipv6=ipv6(C.VPN_HOSTING, found=True, status=Status.WARNING)),
        V.UNCERTAIN,
        (R.IPV6_SERVICES_DISAGREE,),
    ),
    (
        "dns unavailable",
        run(dns=dns(status=Status.UNAVAILABLE)),
        V.UNCERTAIN,
        (R.DNS_UNAVAILABLE,),
    ),
    (
        "dns answer was made up by the network",
        run(dns=dns(status=Status.WARNING)),
        V.UNCERTAIN,
        (R.DNS_RESOLVER_SUSPICIOUS,),
    ),
    (
        "dns resolver is public dns",
        run(dns=dns(C.PUBLIC_DNS, OTHER_ASN)),
        V.UNCERTAIN,
        (R.DNS_RESOLVER_PUBLIC,),
    ),
    (
        "dns resolver unknown, different asn",
        run(dns=dns(C.UNKNOWN, OTHER_ASN)),
        V.UNCERTAIN,
        (R.DNS_OWNER_UNKNOWN,),
    ),
    (
        "interface failed and ipv4 can't vouch",
        run(vpn_interface=interface(None, Status.UNAVAILABLE), ipv4=ipv4(C.UNKNOWN)),
        V.UNCERTAIN,
        (R.VPN_INTERFACE_UNAVAILABLE, R.IPV4_OWNER_UNKNOWN),
    ),
    (
        "router vpn but dns unavailable keeps the note",
        run(vpn_interface=interface(None), dns=dns(status=Status.UNAVAILABLE)),
        V.UNCERTAIN,
        (R.DNS_UNAVAILABLE, R.VPN_INTERFACE_NOT_FOUND),
    ),
]


@pytest.mark.parametrize(
    ("checks", "verdict", "reasons"),
    [pytest.param(c, v, r, id=i) for i, c, v, r in CASES],
)
def test_verdict(
    checks: list[CheckResult], verdict: Verdict, reasons: tuple[Reason, ...]
) -> None:
    assert decide(checks) == VerdictResult(verdict, reasons)


def test_every_verdict_has_a_row() -> None:
    assert {case[2] for case in CASES} == set(Verdict)


def test_missing_check_counts_as_unavailable() -> None:
    checks = [c for c in run() if c.name != "dns"]

    assert decide(checks) == VerdictResult(V.UNCERTAIN, (R.DNS_UNAVAILABLE,))


def test_verdict_values_are_the_report_text() -> None:
    assert Verdict.NOT_PROTECTED == "NOT PROTECTED"
    assert Verdict.LOG_IN_FIRST == "LOG IN FIRST"


# ------------------------------------------- same-network public DNS ------

# WARP's own proxy: loopback addresses, reported against the Wi-Fi interface.
LOCAL = ConfiguredResolver("127.0.2.2", "en0")
IN_TUNNEL = ConfiguredResolver("10.2.0.1", "utun4")
ROUTER = ConfiguredResolver("192.168.0.1", "en0")


@pytest.mark.parametrize(
    ("resolvers", "dns_asn", "expected"),
    [
        pytest.param([LOCAL], VPN_ASN, Verdict.PROTECTED, id="local proxy"),
        pytest.param([IN_TUNNEL], VPN_ASN, Verdict.PROTECTED, id="in the tunnel"),
        pytest.param([ROUTER], VPN_ASN, Verdict.UNCERTAIN, id="router"),
        pytest.param([LOCAL, ROUTER], VPN_ASN, Verdict.UNCERTAIN, id="mixed"),
        pytest.param([], VPN_ASN, Verdict.UNCERTAIN, id="none known"),
        pytest.param([LOCAL], OTHER_ASN, Verdict.UNCERTAIN, id="other network"),
    ],
)
def test_public_dns_in_the_vpns_network(
    resolvers: list[ConfiguredResolver], dns_asn: int, expected: Verdict
) -> None:
    results = run(ipv4=ipv4(C.PUBLIC_DNS), dns=dns(C.PUBLIC_DNS, dns_asn))

    assert decide(results, resolvers).verdict is expected


# --- Baseline matches ------------------------------------------------------


def match(check: str, kind: MatchKind = MatchKind.ASN) -> Match:
    return Match(kind, check, "home")


# (id, checks, matches, expected verdict, expected reasons)
MATCH_CASES = [
    ("nothing-matched", run(), [], V.PROTECTED, (R.BASELINE_VERIFIED,)),
    (
        # Split tunnel: the VPN is up but websites still see home.
        "home-ipv4-with-tunnel",
        run(ipv4=ipv4(C.UNKNOWN)),
        [match("ipv4", MatchKind.IPV4), match("ipv4")],
        V.NOT_PROTECTED,
        (R.BASELINE_MATCH_IPV4, R.BASELINE_MATCH_ASN),
    ),
    (
        "home-ipv4-beats-vpn-class",
        run(),
        [match("ipv4")],
        V.NOT_PROTECTED,
        (R.BASELINE_MATCH_ASN,),
    ),
    (
        "home-ipv4-no-tunnel",
        run(vpn_interface=interface(None), ipv4=ipv4(C.ISP_RESIDENTIAL)),
        [match("ipv4")],
        V.NOT_PROTECTED,
        (R.IPV4_ISP, R.BASELINE_MATCH_ASN),
    ),
    (
        "home-resolver-of-unknown-class",
        run(dns=dns(C.UNKNOWN, ISP_ASN)),
        [match("dns", MatchKind.RESOLVER)],
        V.LEAKING,
        (R.BASELINE_MATCH_RESOLVER,),
    ),
    (
        "home-isp-resolver",
        run(dns=dns(C.ISP_RESIDENTIAL, ISP_ASN)),
        [match("dns")],
        V.LEAKING,
        (R.DNS_RESOLVER_ISP, R.BASELINE_MATCH_ASN),
    ),
    (
        "home-ipv6-prefix",
        run(ipv6=ipv6(C.UNKNOWN, found=True)),
        [match("ipv6", MatchKind.IPV6_PREFIX)],
        V.LEAKING,
        (R.BASELINE_MATCH_IPV6_PREFIX,),
    ),
    (
        "portal-still-wins",
        run(captive_portal=portal(found=True)),
        [match("ipv4")],
        V.LOG_IN_FIRST,
        (R.CAPTIVE_PORTAL,),
    ),
]


@pytest.mark.parametrize(
    ("checks", "matches", "verdict", "reasons"),
    [case[1:] for case in MATCH_CASES],
    ids=[case[0] for case in MATCH_CASES],
)
def test_verdict_with_a_baseline(
    checks: list[CheckResult],
    matches: list[Match],
    verdict: Verdict,
    reasons: tuple[Reason, ...],
) -> None:
    result = decide(checks, matches=matches)

    assert (result.verdict, result.reasons) == (verdict, reasons)


def test_result_carries_the_matches_that_counted() -> None:
    found = [match("dns"), match("ipv6")]

    assert decide(run(dns=dns(C.UNKNOWN)), matches=found).matches == tuple(found)


def test_every_match_kind_has_a_reason() -> None:
    assert [Reason(kind).value for kind in MatchKind] == list(MatchKind)
