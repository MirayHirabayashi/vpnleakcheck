"""Tests for watch's owner cache and change detection. Values are made up."""

import asyncio

import pytest

from vpnleakcheck import watch
from vpnleakcheck.result import Owner
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult
from vpnleakcheck.watch import ChangeTracker, OwnerCache, State, state_of

OK = State(Verdict.PROTECTED)
DOUBT = State(Verdict.UNCERTAIN)
DNS_LEAK = State(Verdict.LEAKING, frozenset({"dns"}))
BOTH_LEAK = State(Verdict.LEAKING, frozenset({"dns", "ipv6"}))
EXPOSED = State(Verdict.NOT_PROTECTED, frozenset({"ipv4"}))


@pytest.mark.parametrize(
    ("states", "news"),
    [
        ([OK, OK], [True, False]),
        ([DOUBT, DOUBT], [True, False]),  # the first round is always shown
        ([OK, EXPOSED, EXPOSED, OK], [True, True, False, True]),
        ([DNS_LEAK, BOTH_LEAK], [True, True]),  # same verdict, more leaking
        ([OK, DOUBT, OK], [True, False, False]),  # a blip
        ([OK, DOUBT, DOUBT, DOUBT], [True, False, True, False]),
        ([OK, DOUBT, OK, DOUBT], [True, False, False, False]),  # not in a row
        ([OK, DOUBT, EXPOSED], [True, False, True]),
    ],
)
def test_change_tracker(states: list[State], news: list[bool]) -> None:
    tracker = ChangeTracker()

    assert [tracker.update(state) for state in states] == news


def test_state_of_names_what_leaks() -> None:
    verdict = VerdictResult(Verdict.LEAKING, (Reason.DNS_RESOLVER_ISP,))

    assert state_of(verdict) == DNS_LEAK


@pytest.mark.parametrize(
    ("answer", "calls"),
    [
        (Owner(asn=64500, country="NL"), 1),
        (Owner(asn=64500), 1),  # no country: still kept
        (Owner(country="NL"), 2),  # no ASN: ask again
        (None, 2),  # failed: ask again
    ],
)
def test_owner_cache(
    monkeypatch: pytest.MonkeyPatch, answer: Owner | None, calls: int
) -> None:
    asked: list[str] = []

    async def fake(client: object, ip: str, seconds: float) -> Owner | None:
        asked.append(ip)
        return answer

    monkeypatch.setattr(watch, "lookup_owner", fake)
    cache = OwnerCache()

    async def twice() -> list[Owner | None]:
        return [await cache.lookup(None, "8.8.8.8", 1.0) for _ in range(2)]

    assert asyncio.run(twice()) == [answer, answer]
    assert len(asked) == calls
