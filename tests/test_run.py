"""Tests for run_checks(): every check together, owners added, verdict decided.

No network: respx answers every HTTP request (IP services, portal probe,
RIPEstat), a fake resolver answers DNS, and fakes stand in for the interface
check and the configured-resolver reader. RIPEstat answers are the saved
fixtures with the ASN and holder swapped per address.
"""

import asyncio
import json
from pathlib import Path
from typing import Any

import dns.resolver
import httpx
import respx

from vpnleakcheck.baseline import Baseline
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.config import load_user_providers
from vpnleakcheck.endpoints import (
    CAPTIVE_PORTAL_ENDPOINT,
    IPV4_ENDPOINTS,
    IPV6_ENDPOINTS,
    OWNERSHIP_ASN_ENDPOINT,
    OWNERSHIP_COUNTRY_ENDPOINT,
    Endpoint,
    Endpoints,
)
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.run import RunResult, run_checks
from vpnleakcheck.verdict import Reason, Verdict

FIXTURES = Path(__file__).parent / "fixtures"

# Made-up global addresses; RIPEstat is faked, so who really owns them doesn't
# matter. ASNs are real entries of known_providers.json, so classify() works.
VPN_IP = "185.65.134.1"
VPN_RESOLVER = "185.65.134.53"
HOME_IP = "73.15.20.30"
M247 = (9009, "M247 M247 Europe SRL")
COMCAST = (7922, "COMCAST-7922 - Comcast Cable Communications, LLC")

TUNNEL_UP = CheckResult("vpn_interface", Status.OK, value="utun4")
NO_TUNNEL = CheckResult("vpn_interface", Status.OK)
CONFIGURED = [ConfiguredResolver(address="10.2.0.1", interface="utun4")]


class FakeResolver:
    """Answers the who's-asking lookup with `address`, or raises if None."""

    def __init__(self, address: str | None) -> None:
        self.address = address

    async def resolve(self, qname: str, rdtype: str) -> object:
        if self.address is None:
            # What a real lookup raises when no DNS server answers in time.
            raise dns.resolver.LifetimeTimeout(timeout=5.0, errors=[])
        return [type("A", (), {"address": self.address})()]


def ripestat_asn(asn: int, holder: str) -> dict[str, Any]:
    body = json.loads((FIXTURES / "ripestat_prefix_overview_ipv4.json").read_text())
    body["data"]["asns"] = [{"asn": asn, "holder": holder}]
    return body


def ripestat_country(country: str) -> dict[str, Any]:
    body = json.loads((FIXTURES / "ripestat_geo_ipv4.json").read_text())
    body["data"]["located_resources"][0]["locations"][0]["country"] = country
    return body


def mock_network(
    public_ip: str | None,
    owners: dict[str, tuple[int, str]],
    country: str = "NL",
) -> respx.Route:
    """Fake every HTTP endpoint. Returns the RIPEstat ASN route, to count calls.

    `public_ip` None means offline: every request fails to connect. IPv6 always
    has no route. `owners` maps an address to (ASN, holder) for RIPEstat.
    """
    offline = httpx.ConnectError("offline")
    for endpoint in IPV4_ENDPOINTS:
        if public_ip is None:
            respx.get(endpoint.url).mock(side_effect=offline)
        else:
            respx.get(endpoint.url).respond(text=public_ip + "\n")
    for endpoint in IPV6_ENDPOINTS:
        respx.get(endpoint.url).mock(side_effect=httpx.ConnectError("no route"))
    if public_ip is None:
        respx.get(CAPTIVE_PORTAL_ENDPOINT.url).mock(side_effect=offline)
    else:
        respx.get(CAPTIVE_PORTAL_ENDPOINT.url).respond(204)

    def asn_answer(request: httpx.Request) -> httpx.Response:
        asn, holder = owners[request.url.params["resource"]]
        return httpx.Response(200, json=ripestat_asn(asn, holder))

    asn_route = respx.get(OWNERSHIP_ASN_ENDPOINT.url).mock(side_effect=asn_answer)
    respx.get(OWNERSHIP_COUNTRY_ENDPOINT.url).respond(json=ripestat_country(country))
    return asn_route


def run(
    resolver_ip: str | None,
    interface: CheckResult = TUNNEL_UP,
    resolver: object | None = None,
    timeout: float = 5.0,
    baselines: dict[str, Baseline] | None = None,
) -> RunResult:
    async def go() -> RunResult:
        async with httpx.AsyncClient() as client:
            return await run_checks(
                client,
                resolver or FakeResolver(resolver_ip),
                timeout=timeout,
                baselines=baselines,
                interfaces=lambda: interface,
                configured=lambda: CONFIGURED,
            )

    return asyncio.run(go())


def by_name(outcome: RunResult) -> dict[str, CheckResult]:
    return {result.name: result for result in outcome.results}


@respx.mock
def test_vpn_run_adds_owners_and_is_protected() -> None:
    mock_network(VPN_IP, {VPN_IP: M247, VPN_RESOLVER: M247})

    outcome = run(VPN_RESOLVER)
    checks = by_name(outcome)

    assert checks["ipv4"].owner == Owner(org=M247[1], asn=9009, country="NL")
    assert checks["ipv4"].classification == Classification.VPN_HOSTING
    assert checks["dns"].owner == Owner(org=M247[1], asn=9009, country="NL")
    assert checks["dns"].classification == Classification.VPN_HOSTING
    assert outcome.verdict.verdict == Verdict.PROTECTED


@respx.mock
def test_returns_every_check_in_report_order_and_the_resolvers() -> None:
    mock_network(VPN_IP, {VPN_IP: M247, VPN_RESOLVER: M247})

    outcome = run(VPN_RESOLVER)

    assert [r.name for r in outcome.results] == [
        "vpn_interface",
        "captive_portal",
        "ipv4",
        "ipv6",
        "dns",
    ]
    assert outcome.resolvers == tuple(CONFIGURED)


@respx.mock
def test_home_isp_without_tunnel_is_not_protected() -> None:
    mock_network(HOME_IP, {HOME_IP: COMCAST, VPN_RESOLVER: COMCAST}, country="US")

    outcome = run(VPN_RESOLVER, interface=NO_TUNNEL)

    assert by_name(outcome)["ipv4"].classification == Classification.ISP_RESIDENTIAL
    assert outcome.verdict.verdict == Verdict.NOT_PROTECTED


@respx.mock
def test_no_ip_means_no_owner_lookup() -> None:
    asn_route = mock_network(VPN_IP, {VPN_IP: M247, VPN_RESOLVER: M247})

    outcome = run(VPN_RESOLVER)

    # IPv4 and DNS were looked up once each; IPv6 found nothing to look up.
    assert asn_route.call_count == 2
    ipv6 = by_name(outcome)["ipv6"]
    assert ipv6.owner is None
    assert ipv6.classification is None


@respx.mock
def test_failed_owner_lookup_keeps_the_check_result() -> None:
    mock_network(VPN_IP, {})
    respx.get(OWNERSHIP_ASN_ENDPOINT.url).respond(500)
    respx.get(OWNERSHIP_COUNTRY_ENDPOINT.url).respond(500)

    outcome = run(VPN_RESOLVER)
    ipv4 = by_name(outcome)["ipv4"]

    assert ipv4.status == Status.OK
    assert ipv4.value == VPN_IP
    assert ipv4.owner is None
    assert ipv4.classification is None
    # Tunnel up but nobody can vouch for the owners: can't call it safe.
    assert outcome.verdict.verdict == Verdict.UNCERTAIN


@respx.mock
def test_offline_does_not_crash_and_is_uncertain() -> None:
    asn_route = mock_network(None, {})

    outcome = run(None)
    checks = by_name(outcome)

    assert checks["ipv4"].status == Status.UNAVAILABLE
    assert checks["dns"].status == Status.UNAVAILABLE
    assert checks["captive_portal"].status == Status.UNAVAILABLE
    assert asn_route.call_count == 0
    assert outcome.verdict.verdict == Verdict.UNCERTAIN


# ------------------------------------------------------------ deadlines -----

DEADLINE = 0.2  # seconds; short so the tests stay fast


class DripBody(httpx.AsyncByteStream):
    """A body that drips forever: each chunk arrives well inside httpx's
    per-read timeout, so only the wall-clock deadline can stop it."""

    def __init__(self, chunk: bytes) -> None:
        self.chunk = chunk

    async def __aiter__(self):
        while True:
            await asyncio.sleep(0.01)
            yield self.chunk


class HangingResolver:
    """A DNS lookup that never answers."""

    async def resolve(self, qname: str, rdtype: str) -> object:
        await asyncio.sleep(3600)
        raise AssertionError("unreachable")


@respx.mock
def test_dripping_portal_probe_is_cut_off_and_unavailable() -> None:
    mock_network(VPN_IP, {VPN_IP: M247, VPN_RESOLVER: M247})
    respx.get(CAPTIVE_PORTAL_ENDPOINT.url).mock(
        return_value=httpx.Response(204, stream=DripBody(b""))
    )

    portal = by_name(run(VPN_RESOLVER, timeout=DEADLINE))["captive_portal"]

    assert portal.status == Status.UNAVAILABLE
    assert "0.2 s" in portal.reason


@respx.mock
def test_hanging_dns_lookup_is_cut_off_and_unavailable() -> None:
    mock_network(VPN_IP, {VPN_IP: M247})

    outcome = run(None, resolver=HangingResolver(), timeout=DEADLINE)
    checks = by_name(outcome)

    assert checks["dns"].status == Status.UNAVAILABLE
    # The other checks finished normally.
    assert checks["ipv4"].classification == Classification.VPN_HOSTING


@respx.mock
def test_slow_owner_lookup_keeps_the_ip() -> None:
    mock_network(VPN_IP, {})
    respx.get(OWNERSHIP_ASN_ENDPOINT.url).mock(
        return_value=httpx.Response(200, stream=DripBody(b" "))
    )

    ipv4 = by_name(run(VPN_RESOLVER, timeout=DEADLINE))["ipv4"]

    # The check's answer survives, and so does the half of the owner that
    # arrived in time (the country); only the slow ASN call is lost.
    assert ipv4.status == Status.OK
    assert ipv4.value == VPN_IP
    assert ipv4.owner == Owner(org=None, asn=None, country="NL")


@respx.mock
def test_user_rules_turn_an_unknown_resolver_into_a_leak(user_config: Path) -> None:
    home_resolver = "73.15.20.53"
    mock_network(
        VPN_IP,
        {VPN_IP: M247, home_resolver: (64500, "EXAMPLENET - Example Home")},
    )
    (user_config / "known_providers.json").write_text(
        '{"asns": [{"asn": 64500, "class": "isp/residential"}]}', encoding="utf-8"
    )
    providers, _ = load_user_providers()

    async def go() -> RunResult:
        async with httpx.AsyncClient() as client:
            return await run_checks(
                client,
                FakeResolver(home_resolver),
                providers=providers,
                interfaces=lambda: TUNNEL_UP,
                configured=lambda: CONFIGURED,
            )

    outcome = asyncio.run(go())

    assert by_name(outcome)["dns"].classification == Classification.ISP_RESIDENTIAL
    assert outcome.verdict.verdict == Verdict.LEAKING


@respx.mock
def test_user_endpoints_are_the_ones_asked() -> None:
    ip_urls = ("https://ip.example.com", "https://ip.example.net")
    for url in ip_urls:
        respx.get(url).respond(text=VPN_IP)
    for url in ("https://ip6.example.com", "https://ip6.example.net"):
        respx.get(url).mock(side_effect=httpx.ConnectError("no route"))
    probe = respx.get("http://probe.example.org/204").respond(204)
    respx.get(OWNERSHIP_ASN_ENDPOINT.url).respond(json=ripestat_asn(*M247))
    respx.get(OWNERSHIP_COUNTRY_ENDPOINT.url).respond(json=ripestat_country("NL"))
    endpoints = Endpoints(
        ipv4=tuple(Endpoint(f"v4-{i}", url) for i, url in enumerate(ip_urls)),
        ipv6=(
            Endpoint("v6-0", "https://ip6.example.com"),
            Endpoint("v6-1", "https://ip6.example.net"),
        ),
        captive_portal=Endpoint("probe", "http://probe.example.org/204"),
        dns_whoami_name="who.example.com",
    )
    asked: list[str] = []

    class Recorder(FakeResolver):
        async def resolve(self, qname: str, rdtype: str) -> object:
            asked.append(qname)
            return await super().resolve(qname, rdtype)

    async def go() -> RunResult:
        async with httpx.AsyncClient() as client:
            return await run_checks(
                client,
                Recorder(VPN_RESOLVER),
                endpoints=endpoints,
                interfaces=lambda: TUNNEL_UP,
                configured=lambda: CONFIGURED,
            )

    outcome = asyncio.run(go())

    # respx fails any request to a URL not mocked above, so the built-in
    # services were not contacted.
    assert by_name(outcome)["ipv4"].value == VPN_IP
    assert "v4-0" in by_name(outcome)["ipv4"].reason
    assert probe.called
    assert asked == ["who.example.com"]
    assert outcome.verdict.verdict == Verdict.PROTECTED


@respx.mock
def test_vpn_run_that_matches_no_baseline_is_verified() -> None:
    mock_network(VPN_IP, {VPN_IP: M247, VPN_RESOLVER: M247})
    home = Baseline(saved="2026-12-30", ipv4=HOME_IP, asn=COMCAST[0])

    outcome = run(VPN_RESOLVER, baselines={"home": home})

    assert outcome.verdict.verdict == Verdict.PROTECTED
    assert Reason.BASELINE_VERIFIED in outcome.verdict.reasons


@respx.mock
def test_home_address_is_matched_against_the_baseline() -> None:
    mock_network(HOME_IP, {HOME_IP: COMCAST, VPN_RESOLVER: M247})
    home = Baseline(saved="2026-12-30", ipv4=HOME_IP, asn=COMCAST[0])

    outcome = run(VPN_RESOLVER, baselines={"home": home})

    assert outcome.verdict.verdict == Verdict.NOT_PROTECTED
    assert {(m.check, m.baseline) for m in outcome.verdict.matches} == {
        ("ipv4", "home")
    }
