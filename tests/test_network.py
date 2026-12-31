"""Tests for reading the Wi-Fi name. Command output is made up."""

import pytest

from vpnleakcheck.checks.network import (
    IPCONFIG,
    NETWORKSETUP,
    NMCLI,
    get_network_name,
)

PORTS = """
Hardware Port: Ethernet Adapter
Device: en4

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: 00:00:5e:00:53:01
"""


def mac(ssid_line: str):
    summary = f"<dictionary> {{\n  BSSID : 00:00:5e:00:53:02\n{ssid_line}\n}}\n"
    outputs = {
        (NETWORKSETUP, "-listallhardwareports"): PORTS,
        (IPCONFIG, "getsummary", "en1"): summary,
    }
    return lambda command: outputs[tuple(command)]


def test_macos_reads_the_wifi_device() -> None:
    run = mac("  SSID : Example Cafe : Guest")

    assert get_network_name("darwin", run) == "Example Cafe : Guest"


@pytest.mark.parametrize("line", ["  SSID : <redacted>", "  Security : NONE"])
def test_macos_hidden_or_missing_name_is_unknown(line: str) -> None:
    assert get_network_name("darwin", mac(line)) == "unknown network"


def test_linux_nmcli_picks_the_network_in_use() -> None:
    listing = " :Neighbour\n*:Example\\:Cafe\n"

    assert get_network_name("linux", lambda command: listing) == "Example:Cafe"


def test_linux_falls_back_to_iwgetid() -> None:
    def run(command: list[str]) -> str | None:
        return None if command[0] == NMCLI else "Example Cafe\n"

    assert get_network_name("linux", run) == "Example Cafe"


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
@pytest.mark.parametrize("output", [None, ""])
def test_no_answer_is_unknown(platform: str, output: str | None) -> None:
    assert get_network_name(platform, lambda command: output) == "unknown network"
