"""The name of the Wi-Fi network (SSID), so history can tell places apart.

A helper, not a check: it has no say in the verdict. Read-only.

Platform notes:
- macOS 15.7 hides the name from programs without Location Services
  permission: `ipconfig getsummary` prints `<redacted>`. Older versions print
  it. We don't ask for the permission.
- Linux: NetworkManager's `nmcli`, else `iwgetid` (wireless-tools).

The name is chosen by whoever runs the network: treat it as untrusted text.
"""

import re
import sys
from collections.abc import Callable

from vpnleakcheck.checks.resolvers import _run
from vpnleakcheck.history import UNKNOWN_NETWORK

NETWORKSETUP = "/usr/sbin/networksetup"
IPCONFIG = "/usr/sbin/ipconfig"
NMCLI = "/usr/bin/nmcli"
IWGETID_PATHS = ("/usr/sbin/iwgetid", "/sbin/iwgetid")
REDACTED = "<redacted>"

Run = Callable[[list[str]], str | None]


def get_network_name(platform: str | None = None, run: Run = _run) -> str:
    """The Wi-Fi name, or "unknown network". Never raises.

    `platform` and `run` exist so tests can pass fakes.
    """
    platform = platform or sys.platform
    name = None
    if platform == "darwin":
        name = _macos_name(run)
    elif platform.startswith("linux"):
        name = _linux_name(run)
    return name or UNKNOWN_NETWORK


def _macos_name(run: Run) -> str | None:
    # The Wi-Fi device is usually en0, but not on every Mac, so look it up.
    ports = run([NETWORKSETUP, "-listallhardwareports"]) or ""
    device = re.search(r"^Hardware Port: Wi-Fi\nDevice: (\w+)$", ports, re.MULTILINE)
    if not device:
        return None
    summary = run([IPCONFIG, "getsummary", device.group(1)]) or ""
    # Anchored at the line start, so the "BSSID :" line doesn't match.
    ssid = re.search(r"^ *SSID : (.+)$", summary, re.MULTILINE)
    if not ssid or ssid.group(1) == REDACTED:
        return None
    return ssid.group(1)


def _linux_name(run: Run) -> str | None:
    # One line per visible network, "*:Name" for the one in use. --rescan no:
    # read the cached list instead of starting a scan.
    listing = run(
        [NMCLI, "-t", "-f", "IN-USE,SSID", "device", "wifi", "list", "--rescan", "no"]
    )
    for line in (listing or "").splitlines():
        if line.startswith("*:") and len(line) > 2:
            # -t puts a backslash before ':' and '\' inside a value.
            return re.sub(r"\\(.)", r"\1", line[2:])
    for path in IWGETID_PATHS:
        output = run([path, "-r"])
        if output is not None:  # installed here
            return output.rstrip("\n") or None
    return None
