"""Tests for CSV and JSON export. All values are made up."""

import csv
import io
import json

import pytest

from vpnleakcheck.history import Run
from vpnleakcheck.history_export import to_export_csv, to_export_json
from vpnleakcheck.verdict import Verdict


def make_run(network: str = "Example Cafe") -> Run:
    checks = {
        "ipv4": {
            "status": "ok",
            "value": "8.8.8.8",
            "owner": {"org": "Example VPN", "asn": 64500, "country": "NL"},
            "class": "vpn/hosting",
        }
    }
    reasons = ("dns_unavailable", "ipv6_unavailable")
    return Run(
        "2026-12-31T08:30:00Z", network, None, Verdict.UNCERTAIN, reasons, checks
    )


def rows(*runs: Run) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(to_export_csv(runs))))


def test_csv_has_one_flat_row_per_run() -> None:
    [row] = rows(make_run())

    assert row["network"] == "Example Cafe"
    assert row["label"] == ""
    assert row["reasons"] == "dns_unavailable ipv6_unavailable"
    assert row["ipv4_value"] == "8.8.8.8"
    assert row["ipv4_asn"] == "64500"
    assert row["dns_value"] == ""  # a check the run doesn't have


def test_csv_with_no_runs_is_only_the_header() -> None:
    assert len(to_export_csv([]).splitlines()) == 1


@pytest.mark.parametrize(
    "name",
    ["=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "\rx", "  =1", "\x1b=1", "\n=1"],
)
def test_a_formula_becomes_text(name: str) -> None:
    [row] = rows(make_run(name))

    assert row["network"].startswith("'")


def test_an_ordinary_name_is_left_alone() -> None:
    [row] = rows(make_run('Cafe "A=B", 2nd floor'))

    assert row["network"] == 'Cafe "A=B", 2nd floor'


def test_csv_drops_escape_sequences_and_newlines() -> None:
    output = to_export_csv([make_run("a\nb\x1b[2J")])

    assert "\x1b" not in output
    assert len(output.splitlines()) == 2


def test_json_keeps_the_raw_value() -> None:
    [run] = json.loads(to_export_json([make_run("=1\x1b")]))

    assert run["network"] == "=1\x1b"
    assert run["checks"]["ipv4"]["owner"]["asn"] == 64500
