"""Turn past runs into CSV or JSON text, for `history --export`."""

import csv
import io
import json
from collections.abc import Sequence
from dataclasses import asdict

from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.checks.dns import DNS_CHECK
from vpnleakcheck.checks.interfaces import INTERFACE_CHECK
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK
from vpnleakcheck.history import Run
from vpnleakcheck.sanitize import clean

# Every check has a status and a value; only these have an owner and a class.
ADDRESS_CHECKS = (IPV4_CHECK, IPV6_CHECK, DNS_CHECK)
ALL_CHECKS = (INTERFACE_CHECK, CAPTIVE_PORTAL_CHECK, *ADDRESS_CHECKS)
OWNER_KEYS = ("org", "asn", "country")

# A spreadsheet reads a cell starting with one of these as a formula.
FORMULA_STARTS = ("=", "+", "-", "@")
CELL_LIMIT = 500  # characters


def to_export_json(runs: Sequence[Run]) -> str:
    """A JSON list, one object per run. `json.dumps` escapes control characters."""
    return json.dumps([asdict(run) for run in runs], indent=2)


def to_export_csv(runs: Sequence[Run]) -> str:
    """A header line, then one row per run. The columns never change."""
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(_header())
    for run in runs:
        writer.writerow(_cell(value) for value in _row(run))
    return out.getvalue()


def _header() -> list[str]:
    columns = ["timestamp", "network", "label", "verdict", "reasons"]
    for name in ALL_CHECKS:
        columns += [f"{name}_status", f"{name}_value"]
        if name in ADDRESS_CHECKS:
            columns += [f"{name}_{key}" for key in (*OWNER_KEYS, "class")]
    return columns


def _row(run: Run) -> list[object]:
    """One run's values, in the order of `_header`."""
    row = [run.timestamp, run.network, run.label, run.verdict, " ".join(run.reasons)]
    for name in ALL_CHECKS:
        check = run.checks.get(name, {})
        row += [check.get("status"), check.get("value")]
        if name in ADDRESS_CHECKS:
            owner = check.get("owner") or {}
            row += [owner.get(key) for key in OWNER_KEYS]
            row.append(check.get("class"))
    return row


def _cell(value: object) -> str:
    """One value as safe spreadsheet text.

    Control characters are dropped, since the CSV may be printed straight to a
    terminal. A leading ' tells a spreadsheet "this is text, not a formula".
    """
    if value is None:
        return ""
    raw = str(value)
    text = clean(raw, limit=CELL_LIMIT)
    # `clean` turns a leading tab or return into a space, so test the original
    # for those, and look past spaces for a formula character.
    if raw.startswith(("\t", "\r")) or text.lstrip().startswith(FORMULA_STARTS):
        return f"'{text}"
    return text
