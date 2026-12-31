"""The requests the kill-switch test makes. killswitch.py judges the answers.

Every request opens a new connection. A connection kept open from before the
disconnect would say nothing about whether new traffic can get out.

Known gap: the services are reached by name, so if only DNS stops working the
requests fail and read as blocked, though traffic to a bare IP might pass.
"""

import asyncio
from dataclasses import replace
from ipaddress import IPv4Address, IPv6Address

import httpx

from vpnleakcheck.checks.ownership import lookup_owner
from vpnleakcheck.endpoints import Endpoint, Endpoints
from vpnleakcheck.killswitch import Poll, VpnIdentity, in_vpn_network, is_vpn

ROUNDS = 10  # one round a second, as the spec says
INTERVAL = 1.0  # seconds between rounds


async def _ask(
    client: httpx.AsyncClient,
    endpoint: Endpoint,
    kind: type[IPv4Address] | type[IPv6Address],
    timeout: float,
) -> Poll:
    """One request: an address, blocked, or a reply we couldn't read."""
    try:
        # A second longer than httpx's own limit, so that a connection that
        # never opens is reported by httpx as ConnectTimeout.
        async with asyncio.timeout(timeout + 1):
            response = await client.get(endpoint.url)
        response.raise_for_status()
        address = kind(response.text.strip())
    except (httpx.ConnectError, httpx.ConnectTimeout):
        return Poll()  # nothing got out
    except (httpx.HTTPError, ValueError, TimeoutError):
        # The connection opened (or we can't tell), so don't call it blocked.
        return Poll(unreadable=True)
    if not address.is_global:
        return Poll(unreadable=True)
    return Poll(str(address))


async def _add_owners(
    client: httpx.AsyncClient,
    polls: list[Poll],
    vpn: VpnIdentity,
    timeout: float,
) -> list[Poll]:
    """Look up who owns each address outside the VPN's networks, once each."""
    outside = list(
        dict.fromkeys(
            p.address for p in polls if p.address and not in_vpn_network(p.address, vpn)
        )
    )
    owners = await asyncio.gather(
        *(lookup_owner(client, address, timeout) for address in outside)
    )
    found = dict(zip(outside, owners, strict=True))
    return [
        replace(p, asn=owner.asn, owner=owner)
        if (owner := found.get(p.address or ""))
        else p
        for p in polls
    ]


async def poll_disconnected(
    client: httpx.AsyncClient,
    vpn: VpnIdentity,
    endpoints: Endpoints,
    timeout: float,
    interval: float = INTERVAL,
) -> list[Poll]:
    """Start a round of requests every `interval` seconds, ROUNDS times."""

    async def one_round() -> list[Poll]:
        return await asyncio.gather(
            *(_ask(client, e, IPv4Address, timeout) for e in endpoints.ipv4),
            *(_ask(client, e, IPv6Address, timeout) for e in endpoints.ipv6),
        )

    rounds = []
    for number in range(ROUNDS):
        if number:
            await asyncio.sleep(interval)
        # A task runs on while we sleep, so a slow request doesn't delay the
        # next round.
        rounds.append(asyncio.create_task(one_round()))
    polls = [poll for answers in await asyncio.gather(*rounds) for poll in answers]
    return await _add_owners(client, polls, vpn, timeout)


async def vpn_returned(
    client: httpx.AsyncClient,
    vpn: VpnIdentity,
    endpoints: Endpoints,
    timeout: float,
    interval: float = INTERVAL,
) -> bool:
    """Wait for the VPN's IPv4 address to show up again; give up after ROUNDS."""
    for number in range(ROUNDS):
        if number:
            await asyncio.sleep(interval)
        polls = await asyncio.gather(
            *(_ask(client, e, IPv4Address, timeout) for e in endpoints.ipv4)
        )
        for poll in await _add_owners(client, polls, vpn, timeout):
            if poll.address and is_vpn(poll.address, poll.asn, vpn):
                return True
    return False


def _client(timeout: float) -> httpx.AsyncClient:
    # No kept-alive connections; no proxy variables, as in a normal run.
    return httpx.AsyncClient(
        timeout=timeout,
        trust_env=False,
        limits=httpx.Limits(max_keepalive_connections=0),
    )


def watch_disconnected(
    vpn: VpnIdentity, endpoints: Endpoints, timeout: float
) -> list[Poll]:
    """poll_disconnected with real network access. Called by the CLI."""

    async def go() -> list[Poll]:
        async with _client(timeout) as client:
            return await poll_disconnected(client, vpn, endpoints, timeout)

    return asyncio.run(go())


def wait_for_vpn(vpn: VpnIdentity, endpoints: Endpoints, timeout: float) -> bool:
    """vpn_returned with real network access. Called by the CLI."""

    async def go() -> bool:
        async with _client(timeout) as client:
            return await vpn_returned(client, vpn, endpoints, timeout)

    return asyncio.run(go())
