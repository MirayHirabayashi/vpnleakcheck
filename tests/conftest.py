"""Setup shared by every test."""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def user_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give each test an empty home folder, and return its config folder.

    Without this, a real ~/.config/vpnleakcheck/ on the developer's machine
    would change what the tests see.
    """
    monkeypatch.setenv("HOME", str(tmp_path))
    folder = tmp_path / ".config" / "vpnleakcheck"
    folder.mkdir(parents=True)
    return folder


@pytest.fixture(autouse=True)
def network_name(monkeypatch: pytest.MonkeyPatch) -> str:
    """Keep CLI tests from reading this machine's real Wi-Fi name."""
    name = "Example Cafe"
    monkeypatch.setattr("vpnleakcheck.cli.get_network_name", lambda: name)
    return name
