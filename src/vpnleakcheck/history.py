"""The history of past runs, in a local SQLite database.

One row per run in ~/.local/share/vpnleakcheck/history.db. It holds real IP
addresses, so only the user can read it (file 0600, folder 0700), and IPv6
addresses are cut to their first 64 bits.
"""

import json
import os
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from vpnleakcheck.baseline import cut_address
from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.result import CheckResult, Status
from vpnleakcheck.verdict import Verdict, VerdictResult, leaking_checks

HISTORY_FILE_NAME = "history.db"
UNKNOWN_NETWORK = "unknown network"
SCHEMA_VERSION = 1

_CREATE = """
CREATE TABLE IF NOT EXISTS runs (
    id        INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,  -- UTC, e.g. 2026-12-31T08:30:00Z
    network   TEXT NOT NULL,  -- Wi-Fi name
    label     TEXT,           -- the user's own name for the place
    verdict   TEXT NOT NULL,
    reasons   TEXT NOT NULL,  -- JSON list of reason codes
    checks    TEXT NOT NULL   -- JSON object, one entry per check
)
"""


@dataclass(frozen=True)
class Run:
    """One past run, as read back from the database."""

    timestamp: str
    network: str
    label: str | None
    verdict: Verdict
    reasons: tuple[str, ...]
    checks: dict[str, dict]


def history_path() -> Path:
    """Where the database lives. Worked out on each call, not at import."""
    return Path.home() / ".local" / "share" / "vpnleakcheck" / HISTORY_FILE_NAME


def record_run(
    results: Iterable[CheckResult],
    verdict: VerdictResult,
    timestamp: datetime,
    *,
    network: str = UNKNOWN_NETWORK,
    label: str | None = None,
) -> None:
    """Append one run. `timestamp` must be timezone-aware.

    Raises OSError or sqlite3.Error if the database can't be written.
    """
    leaking = leaking_checks(verdict)
    checks = {check.name: _stored(check, check.name in leaking) for check in results}
    row = (
        timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        network,
        label,
        verdict.verdict,
        json.dumps(verdict.reasons),
        json.dumps(checks),
    )

    path = history_path()
    _make_private(path)
    # `closing` closes the connection; `with db` is one transaction, which
    # commits if the block succeeds and rolls back if it raises.
    with closing(sqlite3.connect(path)) as db, db:
        _check_version(db)
        db.execute(_CREATE)
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        # The ? marks send the values apart from the SQL text, so a Wi-Fi name
        # like "x'); DROP TABLE runs;--" is stored as text and never run.
        db.execute(
            "INSERT INTO runs (timestamp, network, label, verdict, reasons, checks) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            row,
        )


def read_runs(last: int | None = None) -> list[Run]:
    """Past runs, newest first, at most `last` of them. No database means none.

    Raises OSError, sqlite3.Error or ValueError if it is there but broken.
    """
    path = history_path()
    if not path.exists():  # reading must not create an empty database
        return []
    with closing(sqlite3.connect(path)) as db:
        _check_version(db)
        rows = db.execute(
            "SELECT timestamp, network, label, verdict, reasons, checks "
            "FROM runs ORDER BY id DESC LIMIT ?",
            (-1 if last is None else last,),  # -1 is SQLite for "no limit"
        ).fetchall()
    return [
        Run(
            timestamp=timestamp,
            network=network,
            label=label,
            verdict=Verdict(verdict),
            reasons=tuple(json.loads(reasons)),
            checks=json.loads(checks),
        )
        for timestamp, network, label, verdict, reasons, checks in rows
    ]


def clear_history() -> int:
    """Delete every run and return how many there were.

    Raises OSError, sqlite3.Error or ValueError if the database is broken.
    """
    path = history_path()
    if not path.exists():
        return 0
    with closing(sqlite3.connect(path)) as db:
        _check_version(db)
        with db:
            count = db.execute("DELETE FROM runs").rowcount
        # DELETE only marks the space as free: the addresses would still be in
        # the file. VACUUM rewrites it without them. It can't run inside a
        # transaction, hence after the `with` block.
        db.execute("VACUUM")
    return count


def _stored(check: CheckResult, leaking: bool) -> dict:
    """One check as history keeps it.

    The `reason` sentence is left out on purpose: it can quote full IPv6
    addresses. The verdict's reason codes say what was wrong.
    """
    value = check.value
    if value is not None:
        if check.name == CAPTIVE_PORTAL_CHECK:
            # A login URL often carries the device's MAC or IP in its query.
            parts = urlsplit(value)
            value = f"{parts.scheme}://{parts.hostname}" if parts.hostname else None
        elif ":" in value:  # an IPv6 address; interface names have no colon
            value = cut_address(value)
    return {
        "status": Status.LEAK if leaking else check.status,
        "value": value,
        "owner": asdict(check.owner) if check.owner else None,
        "class": check.classification,
    }


def _make_private(path: Path) -> None:
    """Create the folder and database so only this user can read them."""
    folder = path.parent
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)  # mkdir's mode does nothing to an existing folder
    # Create the file ourselves: SQLite would use the default, wider mode.
    os.close(os.open(path, os.O_CREAT, 0o600))
    path.chmod(0o600)


def _check_version(db: sqlite3.Connection) -> None:
    """Refuse a database written by a newer layout. 0 means a new file."""
    (version,) = db.execute("PRAGMA user_version").fetchone()
    if version not in (0, SCHEMA_VERSION):
        raise ValueError(f"Unknown history version {version}")
