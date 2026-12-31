"""The `--json` output: the same results as the report, for scripts.

Every check always has the same keys (null when empty), so a script never hits
a missing one. Values are raw: the report's sanitiser is for terminals, and
`json.dumps` already escapes control characters.
"""

import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime

from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.result import CheckResult, Status
from vpnleakcheck.verdict import VerdictResult, leaking_checks


def to_json(
    results: Iterable[CheckResult],
    verdict: VerdictResult,
    resolvers: Sequence[ConfiguredResolver],
    timestamp: datetime,
) -> str:
    """Serialise one run. `timestamp` must be timezone-aware."""
    # Checks never mark themselves as leaking (that takes the verdict's view of
    # all of them), so do it here, matching the report's LEAK badges.
    leaking = leaking_checks(verdict)
    document = {
        "verdict": verdict.verdict,
        "reasons": verdict.reasons,
        "matches": [asdict(match) for match in verdict.matches],
        "checks": {
            check.name: {
                "status": Status.LEAK if check.name in leaking else check.status,
                "value": check.value,
                "owner": asdict(check.owner) if check.owner else None,
                "class": check.classification,
                "reason": check.reason,
            }
            for check in results
        },
        "resolvers": [asdict(resolver) for resolver in resolvers],
        "timestamp": timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    # The enums are StrEnums, so they come out as plain strings.
    return json.dumps(document, indent=2)
