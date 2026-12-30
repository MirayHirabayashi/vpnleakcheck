"""The user's own settings, read from ~/.config/vpnleakcheck/.

Every file there is optional and is layered over the built-in defaults. This
module only reads them. The one file the tool writes there, baselines.json,
belongs to baseline.py.
"""

import json
import re
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from vpnleakcheck.checks.ownership import (
    Providers,
    default_providers,
    load_providers,
    merge_providers,
)
from vpnleakcheck.endpoints import Endpoint, Endpoints
from vpnleakcheck.sanitize import clean

PROVIDERS_FILE_NAME = "known_providers.json"
ENDPOINTS_FILE_NAME = "endpoints.json"

# Two, so answers can be compared, and so one service's outage can't pass for
# "no IPv6 route", which counts as safe.
MIN_SERVICES = 2

# Dot-separated labels of at most 63 characters (the DNS limit).
_HOSTNAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*", re.IGNORECASE)

# What reading or checking a user file can raise. OSError: unreadable.
# ValueError: not UTF-8, not JSON, or a bad entry. RecursionError: JSON nested
# thousands of levels deep.
_BAD_FILE = (OSError, ValueError, RecursionError)


def config_dir() -> Path:
    """Where the user's files live. Worked out on each call, not at import."""
    return Path.home() / ".config" / "vpnleakcheck"


def load_user_providers() -> tuple[Providers, str | None]:
    """The built-in classification rules with the user's file on top.

    Returns (rules, warning). No file: the defaults and no warning. A file
    that can't be read or has any mistake: the defaults only, plus a warning
    saying what is wrong. Never raises for a bad user file.
    """
    defaults = default_providers()
    path = config_dir() / PROVIDERS_FILE_NAME
    try:
        user = load_providers(path)
    except FileNotFoundError:
        return defaults, None
    except _BAD_FILE as error:
        return defaults, _warning(path, error)
    return merge_providers(defaults, user), None


def load_user_endpoints() -> tuple[Endpoints, str | None]:
    """The built-in services, with any the user's file names swapped in.

    Returns (services, warning), like `load_user_providers`. A key in the file
    replaces that built-in value as a whole; a missing key keeps it.
    """
    path = config_dir() / ENDPOINTS_FILE_NAME
    try:
        return _parse_endpoints(path.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return Endpoints(), None
    except _BAD_FILE as error:
        return Endpoints(), _warning(path, error)


def _warning(path: Path, error: BaseException) -> str:
    return f"ignoring {path}: {clean(str(error), limit=200)}"


def _parse_endpoints(text: str) -> Endpoints:
    """Check the contents of endpoints.json. Raises ValueError if anything is off."""
    raw = json.loads(text)
    if not isinstance(raw, dict):
        raise ValueError("endpoints.json must be a JSON object")
    known = {"about", "ipv4", "ipv6", "captive_portal", "dns_whoami_name"}
    if extra := sorted(set(raw) - known):
        raise ValueError(f"Unknown key {extra[0]!r}")

    given: dict = {}
    for key in ("ipv4", "ipv6"):
        if key in raw:
            given[key] = _parse_services(key, raw[key])
    if "captive_portal" in raw:
        # Plain HTTP: a login page can't answer in place of an HTTPS address.
        given["captive_portal"] = _parse_endpoint(raw["captive_portal"], "http")
    if "dns_whoami_name" in raw:
        name = raw["dns_whoami_name"]
        if not isinstance(name, str) or "." not in name or not _is_hostname(name):
            raise ValueError(f"'dns_whoami_name' must be a DNS name, not {name!r}")
        given["dns_whoami_name"] = name
    return Endpoints(**given)


def _parse_services(key: str, entries: object) -> tuple[Endpoint, ...]:
    """An IP service list: enough entries, no name or host used twice."""
    if not isinstance(entries, list) or len(entries) < MIN_SERVICES:
        raise ValueError(f"'{key}' must be a list of at least {MIN_SERVICES} services")
    services = tuple(_parse_endpoint(entry, "https") for entry in entries)
    # Names key the answers inside the check, so a repeat would drop one.
    if len({s.name for s in services}) < len(services):
        raise ValueError(f"'{key}' uses a name twice")
    if len({urlsplit(s.url).hostname for s in services}) < len(services):
        raise ValueError(f"'{key}' uses a host twice; they must be separate services")
    return services


def _parse_endpoint(entry: object, scheme: str) -> Endpoint:
    """One {"name": ..., "url": ...} object whose URL uses `scheme`."""
    if not isinstance(entry, dict) or set(entry) != {"name", "url"}:
        raise ValueError(f"A service needs exactly 'name' and 'url': {entry!r}")
    name, url = entry["name"], entry["url"]
    if not isinstance(name, str) or not name.strip() or not isinstance(url, str):
        raise ValueError(f"'name' and 'url' must be non-empty text: {entry!r}")

    parts = urlsplit(url)
    if parts.scheme != scheme:
        raise ValueError(f"{name}: the URL must start with {scheme}://")
    # A URL the HTTP library rejects would crash the check instead of failing
    # it, so try it here. `parts.port` raises for a port above 65535.
    try:
        httpx.URL(url)
    except httpx.InvalidURL as error:
        raise ValueError(f"{name}: bad URL ({error})") from None
    if not _is_hostname(parts.hostname or "") or parts.port == 0:
        raise ValueError(f"{name}: bad host or port in {url!r}")
    return Endpoint(name=name, url=url)


def _is_hostname(host: str) -> bool:
    """A DNS name or an IP address."""
    try:
        ip_address(host)
    except ValueError:
        return _HOSTNAME.fullmatch(host) is not None
    return True
