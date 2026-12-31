"""Tests for the --json output."""

import json
from datetime import datetime, timedelta, timezone

from vpnleakcheck.baseline import Match, MatchKind
from vpnleakcheck.checks.resolvers import ConfiguredResolver
from vpnleakcheck.json_output import to_json
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult

# 09:30 at UTC+2 is 07:30 UTC.
WHEN = datetime(2026, 11, 8, 9, 30, tzinfo=timezone(timedelta(hours=2)))

RESULTS = (
    CheckResult("vpn_interface", Status.OK, value="utun4"),
    CheckResult(
        "dns",
        Status.OK,
        value="198.51.100.7",
        owner=Owner(org="Hotel ISP", asn=64500, country="US"),
        classification=Classification.ISP_RESIDENTIAL,
    ),
)
LEAKING = VerdictResult(Verdict.LEAKING, (Reason.DNS_RESOLVER_ISP,))


def parsed(verdict: VerdictResult = LEAKING) -> dict:
    resolvers = (ConfiguredResolver("10.2.0.1", "utun4"),)
    return json.loads(to_json(RESULTS, verdict, resolvers, WHEN))


def test_top_level_fields() -> None:
    document = parsed()

    assert document["verdict"] == "LEAKING"
    assert document["reasons"] == ["dns_resolver_isp"]
    assert document["resolvers"] == [{"address": "10.2.0.1", "interface": "utun4"}]
    assert document["timestamp"] == "2026-11-08T07:30:00Z"


def test_a_check_blamed_by_the_verdict_is_a_leak() -> None:
    assert parsed()["checks"]["dns"] == {
        "status": "leak",
        "value": "198.51.100.7",
        "owner": {"org": "Hotel ISP", "asn": 64500, "country": "US"},
        "class": "isp/residential",
        "reason": "",
    }


def test_empty_fields_are_null_not_missing() -> None:
    assert parsed()["checks"]["vpn_interface"] == {
        "status": "ok",
        "value": "utun4",
        "owner": None,
        "class": None,
        "reason": "",
    }


def test_a_doubt_does_not_change_the_status() -> None:
    doubt = VerdictResult(Verdict.UNCERTAIN, (Reason.DNS_OWNER_UNKNOWN,))

    assert parsed(doubt)["checks"]["dns"]["status"] == "ok"


def test_matches_are_listed_and_mark_their_check_as_a_leak() -> None:
    match = Match(MatchKind.RESOLVER, "dns", "home")
    verdict = VerdictResult(
        Verdict.LEAKING, (Reason.BASELINE_MATCH_RESOLVER,), (match,)
    )

    document = parsed(verdict)

    assert document["matches"] == [
        {"kind": "baseline_match_resolver", "check": "dns", "baseline": "home"}
    ]
    assert document["checks"]["dns"]["status"] == "leak"


def test_matches_is_an_empty_list_without_a_match() -> None:
    assert parsed()["matches"] == []
