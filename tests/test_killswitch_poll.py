"""Tests for the kill-switch requests. respx answers; nothing real is sent."""

import asyncio

import httpx
import pytest
import respx

from vpnleakcheck import killswitch_poll
from vpnleakcheck.endpoints import Endpoints
from vpnleakcheck.killswitch import Poll, VpnIdentity
from vpnleakcheck.result import Owner

ENDPOINTS = Endpoints()
VPN = VpnIdentity(("8.8.8.8",), frozenset({64500}))
BLOCKED = httpx.ConnectError("no route")


def mock_services(v4: object, v6: object = BLOCKED) -> None:
    for services, answer in ((ENDPOINTS.ipv4, v4), (ENDPOINTS.ipv6, v6)):
        for endpoint in services:
            if isinstance(answer, str):
                respx.get(endpoint.url).respond(text=answer)
            else:
                respx.get(endpoint.url).mock(side_effect=answer)


def poll() -> list[Poll]:
    async def go() -> list[Poll]:
        async with httpx.AsyncClient() as client:
            return await killswitch_poll.poll_disconnected(
                client, VPN, ENDPOINTS, 1.0, interval=0
            )

    return asyncio.run(go())


def returned() -> bool:
    async def go() -> bool:
        async with httpx.AsyncClient() as client:
            return await killswitch_poll.vpn_returned(
                client, VPN, ENDPOINTS, 1.0, interval=0
            )

    return asyncio.run(go())


@pytest.fixture(autouse=True)
def owners(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace the ownership lookup; returns the addresses it was asked about."""
    asked: list[str] = []

    async def fake(client: object, address: str, seconds: float) -> Owner:
        asked.append(address)
        return Owner(org="Example ISP", asn=64501)

    monkeypatch.setattr(killswitch_poll, "lookup_owner", fake)
    return asked


@respx.mock
@pytest.mark.parametrize("error", [BLOCKED, httpx.ConnectTimeout("slow")])
def test_a_failed_connection_is_blocked(error: Exception) -> None:
    mock_services(error, error)

    assert poll() == [Poll()] * 40  # ten rounds of four services


@respx.mock
@pytest.mark.parametrize(
    "answer", [httpx.ReadTimeout("slow"), "<html>login</html>", "192.168.0.1"]
)
def test_a_reply_without_a_public_address_is_unreadable(answer: object) -> None:
    mock_services(answer)

    assert poll()[0] == Poll(unreadable=True)


@respx.mock
def test_an_outside_address_gets_its_owner_looked_up_once(
    owners: list[str],
) -> None:
    mock_services("9.9.9.9\n")

    first = poll()[0]

    assert (first.address, first.asn) == ("9.9.9.9", 64501)
    assert first.owner and first.owner.org == "Example ISP"
    assert owners == ["9.9.9.9"]


@respx.mock
def test_the_vpns_own_network_needs_no_lookup(owners: list[str]) -> None:
    mock_services("8.8.8.9")

    assert poll()[0] == Poll("8.8.8.9")
    assert owners == []


@respx.mock
def test_vpn_returned() -> None:
    mock_services("8.8.8.8")

    assert returned()


@respx.mock
def test_vpn_not_returned() -> None:
    mock_services(BLOCKED)

    assert not returned()
