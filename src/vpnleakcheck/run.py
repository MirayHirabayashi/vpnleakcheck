"""Run every check for one `vpnleakcheck` run and decide the verdict.

This is the only module that knows which checks exist and how they fit
together. The checks don't know about each other, and the verdict and report
only see the finished `CheckResult`s.
"""

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace

import httpx

from vpnleakcheck.baseline import Baseline, compare
from vpnleakcheck.checks.captive_portal import (
    CAPTIVE_PORTAL_CHECK,
    check_captive_portal,
)
from vpnleakcheck.checks.dns import (
    DNS_CHECK,
    AsyncResolver,
    check_dns,
    make_system_resolver,
)
from vpnleakcheck.checks.interfaces import check_interfaces
from vpnleakcheck.checks.ownership import Providers, classify, lookup_owner
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK, check_ipv4, check_ipv6
from vpnleakcheck.checks.resolvers import ConfiguredResolver, get_configured_resolvers
from vpnleakcheck.endpoints import Endpoints
from vpnleakcheck.result import CheckResult, Owner, Status
from vpnleakcheck.verdict import VerdictResult, decide

DEFAULT_TIMEOUT = 5.0  # seconds; the CLI's --timeout default

# lookup_owner, or something that stands in for it (watch passes a cache).
OwnerLookup = Callable[[httpx.AsyncClient, str, float], Awaitable[Owner | None]]


@dataclass(frozen=True)
class RunResult:
    """Everything one run found: what the report (and later --json) prints."""

    results: tuple[CheckResult, ...]
    verdict: VerdictResult
    resolvers: tuple[ConfiguredResolver, ...]


async def _within(
    name: str, check: Awaitable[CheckResult], seconds: float
) -> CheckResult:
    """Wait at most `seconds` for `check`; past that it is `unavailable`.

    httpx's timeout limits each read, not a whole request, so a network that
    sends one byte every few seconds never trips it. `asyncio.timeout` counts
    wall-clock time and cancels the check however busy it looks.
    """
    try:
        async with asyncio.timeout(seconds):
            return await check
    except TimeoutError:
        return CheckResult(
            name=name,
            status=Status.UNAVAILABLE,
            reason=f"No answer within {seconds:g} s",
        )


async def _with_owner(
    client: httpx.AsyncClient,
    name: str,
    check: Awaitable[CheckResult],
    seconds: float,
    providers: Providers | None,
    lookup: OwnerLookup,
) -> CheckResult:
    """Run `check`, then add the owner and class of the IP it found.

    Each IP check and its own owner lookup form one chain, and the chains run
    side by side. So the IPv4 owner lookup starts as soon as the IPv4 check is
    done, without waiting for a slow DNS check.

    Each stage gets its own `seconds`, so a slow owner lookup never throws
    away an IP the check already found. No IP found, or nothing learned about
    its owner: the result is returned unchanged (`owner` and `classification`
    stay None, which the verdict reads as "owner unknown").
    """
    result = await _within(name, check, seconds)
    if result.value is None:
        return result
    owner = await lookup(client, result.value, seconds)
    if owner is None:
        return result
    return replace(result, owner=owner, classification=classify(owner, providers))


async def run_checks(
    client: httpx.AsyncClient,
    resolver: AsyncResolver,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    providers: Providers | None = None,
    endpoints: Endpoints | None = None,
    baselines: Mapping[str, Baseline] | None = None,
    interfaces: Callable[[], CheckResult] = check_interfaces,
    configured: Callable[[], list[ConfiguredResolver]] = get_configured_resolvers,
    lookup: OwnerLookup = lookup_owner,
) -> RunResult:
    """Run every check at once, add owners, and decide the verdict.

    No stage (a check, or an owner lookup) waits longer than `timeout`
    seconds, so the run ends within about twice that. The caller owns `client`
    and `resolver`. `providers` are the classification rules and `endpoints`
    the services to ask (None: the built-in ones). `baselines` are the saved
    networks to compare with (none: no comparison). `lookup` finds an IP's
    owner. `interfaces` and `configured` exist so tests can pass fakes.
    """
    services = endpoints or Endpoints()
    # Reading local interfaces is instant, so it runs directly.
    interface_result = interfaces()

    # Three chains of at most two RIPEstat calls each: 6 requests at once,
    # within RIPEstat's limit of 8 parallel requests per IP.
    portal, ipv4, ipv6, dns, resolvers = await asyncio.gather(
        _within(
            CAPTIVE_PORTAL_CHECK,
            check_captive_portal(client, services.captive_portal),
            timeout,
        ),
        _with_owner(
            client,
            IPV4_CHECK,
            check_ipv4(client, services.ipv4),
            timeout,
            providers,
            lookup,
        ),
        _with_owner(
            client,
            IPV6_CHECK,
            check_ipv6(client, services.ipv6),
            timeout,
            providers,
            lookup,
        ),
        _with_owner(
            client,
            DNS_CHECK,
            check_dns(resolver, services.dns_whoami_name),
            timeout,
            providers,
            lookup,
        ),
        # Runs a command (scutil / resolvectl), which blocks: give it a thread
        # so the network checks keep going meanwhile. No deadline here: a
        # thread can't be cancelled, so the command has its own 5 s limit.
        asyncio.to_thread(configured),
    )

    results = (interface_result, portal, ipv4, ipv6, dns)
    # None, not (), when nothing is saved: the verdict only says "verified"
    # after a real comparison.
    matches = compare(results, baselines, providers) if baselines else None
    return RunResult(
        results=results,
        verdict=decide(results, resolvers, matches),
        resolvers=tuple(resolvers),
    )


def run(
    timeout: float,
    providers: Providers,
    endpoints: Endpoints,
    baselines: Mapping[str, Baseline] | None = None,
    lookup: OwnerLookup = lookup_owner,
) -> RunResult:
    """Run every check with real network access. Called by the CLI."""

    async def go() -> RunResult:
        # trust_env=False: ignore proxy variables (HTTPS_PROXY, ALL_PROXY), so
        # we measure the direct route the browser and the DNS check use.
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
            return await run_checks(
                client,
                make_system_resolver(timeout),
                timeout=timeout,
                providers=providers,
                endpoints=endpoints,
                baselines=baselines,
                lookup=lookup,
            )

    return asyncio.run(go())
