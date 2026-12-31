"""The decisions behind `watch`: what to remember and when to speak up.

No loop and no output here. `watch` runs the checks again and again, so it
needs two things a single run doesn't: owners it has already looked up, and the
last state it told the user about.
"""

from dataclasses import dataclass

import httpx

from vpnleakcheck.checks.ownership import lookup_owner
from vpnleakcheck.result import Owner
from vpnleakcheck.verdict import Verdict, VerdictResult, leaking_checks


class OwnerCache:
    """`lookup_owner` that asks about each address only once.

    Use `cache.lookup` wherever `lookup_owner` is expected. RIPEstat allows
    about 1000 requests a day without registering, and a run every 30 s would
    pass that within hours. Lives as long as the process; nothing is saved.
    """

    def __init__(self) -> None:
        self._owners: dict[str, Owner] = {}

    async def lookup(
        self, client: httpx.AsyncClient, ip: str, seconds: float
    ) -> Owner | None:
        if ip in self._owners:
            return self._owners[ip]
        owner = await lookup_owner(client, ip, seconds)
        # Only keep an answer with an ASN, which the verdict needs: a failed or
        # half-failed lookup is tried again next round. A missing country is
        # kept, as some addresses never have one.
        if owner is not None and owner.asn is not None:
            self._owners[ip] = owner
        return owner


@dataclass(frozen=True)
class State:
    """What the user cares about in one round."""

    verdict: Verdict
    leaking: frozenset[str] = frozenset()  # names of the checks that leak


def state_of(verdict: VerdictResult) -> State:
    return State(verdict.verdict, frozenset(leaking_checks(verdict)))


class ChangeTracker:
    """Says whether a round's state is news.

    The first round always is. After that, a different verdict or a different
    set of leaks is news at once, except UNCERTAIN: one slow lookup can cause
    it, so it has to show up two rounds in a row.
    """

    def __init__(self) -> None:
        self._reported: State | None = None
        self._unconfirmed = False  # last round was a first UNCERTAIN

    def update(self, state: State) -> bool:
        """Take one round's state. True means: tell the user."""
        if state == self._reported:
            self._unconfirmed = False
            return False
        doubtful = state.verdict is Verdict.UNCERTAIN
        if doubtful and self._reported is not None and not self._unconfirmed:
            self._unconfirmed = True
            return False
        self._reported = state
        self._unconfirmed = False
        return True
