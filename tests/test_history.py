"""Tests for the history database. All values are made up.

The autouse `user_config` fixture points HOME at an empty folder, so nothing
here touches the real ~/.local/share.
"""

import json
import sqlite3
import stat
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vpnleakcheck.history import clear_history, history_path, read_runs, record_run
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.verdict import Reason, Verdict, VerdictResult

WHEN = datetime(2026, 12, 31, 9, 30, tzinfo=timezone(timedelta(hours=1)))
OK = VerdictResult(Verdict.PROTECTED, ())
IPV4 = CheckResult(
    name="ipv4",
    status=Status.OK,
    value="8.8.8.8",
    owner=Owner(org="EXAMPLE - Example VPN", asn=64500, country="NL"),
    classification=Classification.VPN_HOSTING,
)


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_a_run_reads_back() -> None:
    record_run([IPV4], OK, WHEN, network="Example Cafe", label="lobby")

    [run] = read_runs()

    assert run.timestamp == "2026-12-31T08:30:00Z"  # stored as UTC
    assert (run.network, run.label) == ("Example Cafe", "lobby")
    assert run.verdict is Verdict.PROTECTED
    assert run.checks["ipv4"] == {
        "status": "ok",
        "value": "8.8.8.8",
        "owner": {"org": "EXAMPLE - Example VPN", "asn": 64500, "country": "NL"},
        "class": "vpn/hosting",
    }


def test_the_network_defaults_to_unknown() -> None:
    record_run([IPV4], OK, WHEN)

    [run] = read_runs()

    assert (run.network, run.label) == ("unknown network", None)


def test_newest_first_and_last_limits_the_rows() -> None:
    for name in ("first", "second", "third"):
        record_run([IPV4], OK, WHEN, network=name)

    assert [run.network for run in read_runs()] == ["third", "second", "first"]
    assert [run.network for run in read_runs(last=2)] == ["third", "second"]


def test_a_blamed_check_is_stored_as_a_leak() -> None:
    verdict = VerdictResult(Verdict.NOT_PROTECTED, (Reason.IPV4_ISP,))

    record_run([IPV4], verdict, WHEN)

    [run] = read_runs()
    assert run.reasons == (Reason.IPV4_ISP,)
    assert run.checks["ipv4"]["status"] == "leak"


def test_no_full_ipv6_address_reaches_the_file() -> None:
    address = "2a02:8109:b6c0:1d00:1:2:3:4"
    results = [
        CheckResult(
            name=name,
            status=Status.OK,
            value=address,
            reason=f"Answered by {address}",
        )
        for name in ("ipv6", "dns")
    ]

    record_run(results, OK, WHEN)

    [run] = read_runs()
    assert run.checks["ipv6"]["value"] == "2a02:8109:b6c0:1d00::/64"
    assert run.checks["dns"]["value"] == "2a02:8109:b6c0:1d00::/64"
    assert b"1:2:3:4" not in history_path().read_bytes()


def test_a_portal_url_keeps_only_scheme_and_host() -> None:
    portal = CheckResult(
        name="captive_portal",
        status=Status.WARNING,
        value="http://login.example.com:8080/start?mac=00-00-5E-00-53-01",
    )

    record_run([portal], OK, WHEN)

    [run] = read_runs()
    assert run.checks["captive_portal"]["value"] == "http://login.example.com"


def test_a_hostile_network_name_is_only_text() -> None:
    name = "x'); DROP TABLE runs;--"

    record_run([IPV4], OK, WHEN, network=name)
    record_run([IPV4], OK, WHEN)

    assert [run.network for run in read_runs()] == ["unknown network", name]


def test_only_the_user_can_read_the_database() -> None:
    history_path().parent.mkdir(parents=True, mode=0o755)

    record_run([IPV4], OK, WHEN)

    assert mode(history_path()) == 0o600
    assert mode(history_path().parent) == 0o700


def test_reading_without_a_database_creates_nothing() -> None:
    assert read_runs() == []
    assert not history_path().exists()


def test_a_file_that_is_not_a_database_raises() -> None:
    history_path().parent.mkdir(parents=True)
    history_path().write_text(json.dumps({"not": "sqlite"}) * 20)

    with pytest.raises(sqlite3.Error):
        read_runs()
    with pytest.raises(sqlite3.Error):
        record_run([IPV4], OK, WHEN)


def test_a_newer_database_is_left_alone() -> None:
    record_run([IPV4], OK, WHEN)
    with closing(sqlite3.connect(history_path())) as db:
        db.execute("PRAGMA user_version = 99")

    with pytest.raises(ValueError, match="version 99"):
        record_run([IPV4], OK, WHEN)
    with pytest.raises(ValueError, match="version 99"):
        read_runs()


def test_clear_removes_the_data_from_the_file_itself() -> None:
    record_run([IPV4], OK, WHEN, network="Example Cafe")
    record_run([IPV4], OK, WHEN)

    assert clear_history() == 2

    assert read_runs() == []
    content = history_path().read_bytes()
    assert b"Example Cafe" not in content
    assert b"8.8.8.8" not in content


def test_clear_without_a_database_creates_nothing() -> None:
    assert clear_history() == 0
    assert not history_path().exists()
