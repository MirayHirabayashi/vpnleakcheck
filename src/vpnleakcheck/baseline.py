"""Saved fingerprints of the user's real networks ("baselines").

All of them live in one file, ~/.config/vpnleakcheck/baselines.json:

    {"version": 1, "baselines": {"home": {...}, "phone-hotspot": {...}}}

The file holds a real home IP address, so only the user can read it (file
0600, folder 0700), and only the first 64 bits of an IPv6 address are kept.
"""

import json
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, fields
from datetime import date
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address, ip_network
from pathlib import Path

from vpnleakcheck.checks.captive_portal import CAPTIVE_PORTAL_CHECK
from vpnleakcheck.checks.dns import DNS_CHECK
from vpnleakcheck.checks.interfaces import INTERFACE_CHECK
from vpnleakcheck.checks.ownership import Providers, classify
from vpnleakcheck.checks.public_ip import IPV4_CHECK, IPV6_CHECK
from vpnleakcheck.config import config_dir
from vpnleakcheck.result import CheckResult, Classification, Owner, Status
from vpnleakcheck.sanitize import clean

BASELINES_FILE_NAME = "baselines.json"
DEFAULT_NAME = "home"
FILE_VERSION = 1

_NAME = re.compile(r"[A-Za-z0-9_-]{1,32}")
_COUNTRY = re.compile(r"[A-Z]{2}")


@dataclass(frozen=True)
class Baseline:
    """One real network, as seen with the VPN off.

    `ipv4` and `asn` are the signals a baseline can't do without. The rest is
    None when the network doesn't have it or the lookup didn't answer.
    """

    saved: str  # ISO date, e.g. "2026-12-30"
    ipv4: str
    asn: int
    org: str | None = None
    country: str | None = None
    ipv6_prefix: str | None = None  # a /64, see cut_ipv6
    resolver: str | None = None  # an IPv4 address, or an IPv6 /64
    resolver_asn: int | None = None


def cut_ipv6(address: str) -> str:
    """Keep only the network half of an IPv6 address.

    "2a02:8109:b6c0:1d00:1:2:3:4" becomes "2a02:8109:b6c0:1d00::/64". The
    dropped half identifies the device, and it changes often anyway.
    """
    # Going through int drops a "%en0" zone suffix.
    number = int(IPv6Address(address))
    return str(IPv6Network((number, 64), strict=False))


def cut_address(address: str) -> str:
    """An address as a baseline stores it: IPv4 unchanged, IPv6 cut to /64."""
    if isinstance(ip_address(address), IPv4Address):
        return address
    return cut_ipv6(address)


class MatchKind(StrEnum):
    """What a run has in common with a baseline. Values are the reason codes."""

    ASN = "baseline_match_asn"
    IPV4 = "baseline_match_ipv4"
    IPV6_PREFIX = "baseline_match_ipv6_prefix"
    RESOLVER = "baseline_match_resolver"


@dataclass(frozen=True)
class Match:
    """One thing a check saw that belongs to a saved network."""

    kind: MatchKind
    check: str  # "ipv4", "ipv6" or "dns"
    baseline: str  # its name, e.g. "home"


def compare(
    results: Iterable[CheckResult],
    baselines: Mapping[str, Baseline],
    providers: Providers | None = None,
) -> tuple[Match, ...]:
    """Everything this run shares with any saved network.

    Only says what matches; the verdict decides what that means. A public DNS
    resolver never matches: a VPN can use 8.8.8.8 too.
    """
    by_name = {result.name: result for result in results}
    ipv4 = by_name.get(IPV4_CHECK)
    ipv6 = by_name.get(IPV6_CHECK)
    dns = by_name.get(DNS_CHECK)

    def asn_of(check: CheckResult) -> int | None:
        return check.owner.asn if check.owner else None

    def is_public(asn: int) -> bool:
        return classify(Owner(asn=asn), providers) is Classification.PUBLIC_DNS

    matches: list[Match] = []
    for name, saved in baselines.items():

        def found(kind: MatchKind, check: str, name: str = name) -> None:
            matches.append(Match(kind, check, name))

        if ipv4 and ipv4.value:
            if ipv4.value == saved.ipv4:
                found(MatchKind.IPV4, IPV4_CHECK)
            if asn_of(ipv4) == saved.asn:
                found(MatchKind.ASN, IPV4_CHECK)

        if ipv6 and ipv6.value:
            if cut_ipv6(ipv6.value) == saved.ipv6_prefix:
                found(MatchKind.IPV6_PREFIX, IPV6_CHECK)
            if asn_of(ipv6) == saved.asn:
                found(MatchKind.ASN, IPV6_CHECK)

        # A warning means the network made the answer up: nothing to compare.
        if not (dns and dns.value and dns.status is Status.OK):
            continue
        if dns.classification is Classification.PUBLIC_DNS:
            continue
        if cut_address(dns.value) == saved.resolver:
            # Owner lookups fail now and then, so use either run's ASN. With
            # neither, we can't rule out public DNS, so it doesn't count.
            known = {saved.resolver_asn, asn_of(dns)} - {None}
            if known and not any(is_public(asn) for asn in known):
                found(MatchKind.RESOLVER, DNS_CHECK)
        if asn_of(dns) == saved.asn:
            found(MatchKind.ASN, DNS_CHECK)

    return tuple(matches)


class Refused(ValueError):
    """This run must not be saved as a baseline. The message says why."""


def fingerprint(
    results: Iterable[CheckResult], today: date, *, force: bool = False
) -> Baseline:
    """Turn one run's results into a baseline of the current network.

    Raises Refused if the network seen isn't clearly the user's own (login
    page, VPN on) or the IPv4 address and its ASN are missing. `force` skips
    only the VPN test.
    """
    by_name = {result.name: result for result in results}

    def get(name: str) -> CheckResult:
        return by_name.get(name, CheckResult(name=name, status=Status.UNAVAILABLE))

    if get(CAPTIVE_PORTAL_CHECK).status is Status.WARNING:
        raise Refused("This Wi-Fi wants you to log in first. Log in, then try again.")

    ipv4 = get(IPV4_CHECK)
    if not force and (why := _vpn_sign(get(INTERFACE_CHECK), ipv4)):
        raise Refused(
            f"{why}. Disconnect your VPN and try again, or use --force if this "
            "really is your own network."
        )

    if ipv4.value is None:
        raise Refused("No IPv4 service answered. Check your connection and try again.")
    if ipv4.status is not Status.OK:
        raise Refused("The IP services gave different addresses. Try again.")
    owner = ipv4.owner
    if owner is None or owner.asn is None:
        raise Refused("Couldn't look up who owns your IPv4 address. Try again.")

    # The rest is optional: saved when the check gave a clean answer.
    ipv6 = get(IPV6_CHECK)
    dns = get(DNS_CHECK)
    prefix = resolver = resolver_asn = None
    if ipv6.status is Status.OK and ipv6.value:
        prefix = cut_ipv6(ipv6.value)
    if dns.status is Status.OK and dns.value:
        resolver = cut_address(dns.value)
        resolver_asn = (dns.owner or Owner()).asn

    return Baseline(
        saved=today.isoformat(),
        ipv4=ipv4.value,
        asn=owner.asn,
        org=owner.org,
        country=owner.country,
        ipv6_prefix=prefix,
        resolver=resolver,
        resolver_asn=resolver_asn,
    )


def _vpn_sign(interface: CheckResult, ipv4: CheckResult) -> str | None:
    """Why it looks like a VPN is on, or None if nothing suggests one."""
    if interface.status is Status.UNAVAILABLE:
        return "Couldn't check for a VPN interface"
    if interface.value:
        return f"A VPN interface is up ({interface.value})"
    # No tunnel here, but the address says VPN: e.g. a VPN on the router.
    if ipv4.classification in (Classification.VPN_HOSTING, Classification.PUBLIC_DNS):
        return "Your IPv4 address belongs to a VPN or hosting network"
    return None


def baselines_path() -> Path:
    return config_dir() / BASELINES_FILE_NAME


def load_baselines() -> dict[str, Baseline]:
    """Every saved baseline by name. No file means none.

    Raises ValueError or OSError if the file is there but broken.
    """
    try:
        text = baselines_path().read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        raw = json.loads(text)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None

    if not isinstance(raw, dict) or set(raw) != {"version", "baselines"}:
        raise ValueError("Expected 'version' and 'baselines'")
    if raw["version"] != FILE_VERSION:
        raise ValueError(f"Unknown file version {raw['version']!r}")
    if not isinstance(raw["baselines"], dict):
        raise ValueError("'baselines' must be an object")
    return {
        check_name(name): _parse(name, entry)
        for name, entry in raw["baselines"].items()
    }


def read_baselines() -> tuple[dict[str, Baseline], str | None]:
    """Like load_baselines, but a broken file gives a warning, not an error."""
    try:
        return load_baselines(), None
    except (OSError, ValueError) as error:
        message = clean(str(error), limit=200)
        return {}, f"ignoring {baselines_path()}: {message}"


def save_baseline(name: str, baseline: Baseline) -> None:
    """Add or replace one baseline.

    Raises ValueError for a bad name or value, and also when the existing file
    is broken: writing over it would silently delete the other baselines.
    """
    check_name(name)
    _parse(name, asdict(baseline))  # never write what we couldn't read back
    baselines = load_baselines()
    baselines[name] = baseline
    _write(baselines)


def clear_baseline(name: str) -> bool:
    """Delete one baseline. False if there was none by that name."""
    baselines = load_baselines()
    if name not in baselines:
        return False
    del baselines[name]
    if baselines:
        _write(baselines)
    else:
        baselines_path().unlink()  # nothing left: leave no file behind
    return True


def check_name(name: str) -> str:
    """Return `name` if it is allowed, else raise ValueError."""
    if not _NAME.fullmatch(name):
        raise ValueError(
            f"Bad baseline name {name!r}: use 1-32 letters, digits, '-' or '_'"
        )
    return name


def _write(baselines: dict[str, Baseline]) -> None:
    """Replace the file in one step, readable by this user only.

    We write a temporary file next to it and rename that over the old one. A
    rename within one folder is atomic: a crash leaves the old file or the new
    one, never half of one.
    """
    path = baselines_path()
    folder = path.parent
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)  # the user may have created it with wider permissions

    data = {
        "version": FILE_VERSION,
        "baselines": {name: asdict(b) for name, b in baselines.items()},
    }
    # mkstemp creates the file as 0600, so it is private from the first byte.
    handle, temp_name = tempfile.mkstemp(dir=folder, prefix=".baselines-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as temp:
            json.dump(data, temp, indent=2)
            temp.flush()
            os.fsync(temp.fileno())  # on disk before it takes the real name
        os.replace(temp_name, path)
    finally:
        Path(temp_name).unlink(missing_ok=True)  # only left if something failed


def _parse(name: str, entry: object) -> Baseline:
    """Check one stored entry. Raises ValueError if anything is off."""
    keys = {field.name for field in fields(Baseline)}
    if not isinstance(entry, dict) or set(entry) != keys:
        raise ValueError(f"{name}: needs exactly the keys {', '.join(sorted(keys))}")

    def require(key: str, ok: bool) -> None:
        if not ok:
            raise ValueError(f"{name}: bad {key!r}: {entry[key]!r}")

    require("saved", _is_date(entry["saved"]))
    require("ipv4", _is_ipv4(entry["ipv4"]))
    require("asn", _is_asn(entry["asn"]))
    require("org", entry["org"] is None or isinstance(entry["org"], str))
    country = entry["country"]
    require(
        "country",
        country is None
        or (isinstance(country, str) and _COUNTRY.fullmatch(country) is not None),
    )
    prefix = entry["ipv6_prefix"]
    require("ipv6_prefix", prefix is None or _is_prefix(prefix))
    resolver = entry["resolver"]
    require("resolver", resolver is None or _is_ipv4(resolver) or _is_prefix(resolver))
    require(
        "resolver_asn",
        entry["resolver_asn"] is None or _is_asn(entry["resolver_asn"]),
    )
    return Baseline(**entry)


def _is_date(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _is_ipv4(value: object) -> bool:
    # isinstance first: ip_address also accepts plain integers.
    if not isinstance(value, str):
        return False
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return isinstance(address, IPv4Address) and address.is_global


def _is_prefix(value: object) -> bool:
    """A global IPv6 /64. A full address is rejected, even hand-written."""
    if not isinstance(value, str) or "/" not in value:
        return False
    try:
        network = ip_network(value)  # raises if bits are set past the /64
    except ValueError:
        return False
    return (
        isinstance(network, IPv6Network)
        and network.prefixlen == 64
        and network.is_global
    )


def _is_asn(value: object) -> bool:
    # bool is a kind of int in Python, so rule it out.
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2**32
