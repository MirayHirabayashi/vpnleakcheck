"""Run every check for one `vpnleakcheck` run and decide the verdict.

This is the only module that knows which checks exist and how they fit
together. The checks don't know about each other, and the verdict and report
only see the finished `CheckResult`s.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace

import httpx

from vpnleakcheck.checks.captive_portal import check_captive_portal
from vpnleakcheck.checks.dns import AsyncResolver, check_dns, make_system_resolver
from vpnleakcheck.checks.interfaces import check_interfaces
from vpnleakcheck.checks.ownership import classify, lookup_owner
from vpnleakcheck.checks.public_ip import check_ipv4, check_ipv6
from vpnleakcheck.checks.resolvers import ConfiguredResolver, get_configured_resolvers
from vpnleakcheck.result import CheckResult
from vpnleakcheck.verdict import VerdictResult, decide


@dataclass(frozen=True)
class RunResult:
    """Everything one run found: what the report (and later --json) prints."""

    results: tuple[CheckResult, ...]
    verdict: VerdictResult
    resolvers: tuple[ConfiguredResolver, ...]


async def _with_owner(
    client: httpx.AsyncClient, check: Awaitable[CheckResult]
) -> CheckResult:
    """Wait for `check`, then add the owner and class of the IP it found.

    Each IP check and its own owner lookup form one chain, and the chains run
    side by side. So the IPv4 owner lookup starts as soon as the IPv4 check is
    done, without waiting for a slow DNS check.

    No IP found, or nothing learned about its owner: the result is returned
    unchanged (`owner` and `classification` stay None, which the verdict reads
    as "owner unknown").
    """
    result = await check
    if result.value is None:
        return result
    owner = await lookup_owner(client, result.value)
    if owner is None:
        return result
    return replace(result, owner=owner, classification=classify(owner))


async def run_checks(
    client: httpx.AsyncClient,
    resolver: AsyncResolver,
    *,
    interfaces: Callable[[], CheckResult] = check_interfaces,
    configured: Callable[[], list[ConfiguredResolver]] = get_configured_resolvers,
) -> RunResult:
    """Run every check at once, add owners, and decide the verdict.

    The caller owns `client` and `resolver`, so one timeout covers the run.
    `interfaces` and `configured` exist so tests can pass fakes.
    """
    # Reading local interfaces is instant, so it runs directly.
    interface_result = interfaces()

    # Three chains of at most two RIPEstat calls each: 6 requests at once,
    # within RIPEstat's limit of 8 parallel requests per IP.
    portal, ipv4, ipv6, dns, resolvers = await asyncio.gather(
        check_captive_portal(client),
        _with_owner(client, check_ipv4(client)),
        _with_owner(client, check_ipv6(client)),
        _with_owner(client, check_dns(resolver)),
        # Runs a command (scutil / resolvectl), which blocks: give it a thread
        # so the network checks keep going meanwhile.
        asyncio.to_thread(configured),
    )

    results = (interface_result, portal, ipv4, ipv6, dns)
    return RunResult(
        results=results, verdict=decide(results), resolvers=tuple(resolvers)
    )


def run(timeout: float) -> RunResult:
    """Run every check with real network access. Called by the CLI."""

    async def go() -> RunResult:
        async with httpx.AsyncClient(timeout=timeout) as client:
            return await run_checks(client, make_system_resolver(timeout))

    return asyncio.run(go())
