"""Tests for the user's override files. All ASNs, names and hosts are made up."""

import json
from pathlib import Path

import pytest

from vpnleakcheck.checks.ownership import classify, default_providers
from vpnleakcheck.config import load_user_endpoints, load_user_providers
from vpnleakcheck.endpoints import Endpoint, Endpoints
from vpnleakcheck.result import Classification, Owner

DOC_ASN = 64500  # reserved for documentation
M247_ASN = 9009  # built-in: vpn/hosting


def write_user_file(folder: Path, rules: object) -> None:
    path = folder / "known_providers.json"
    path.write_text(json.dumps(rules), encoding="utf-8")


def test_no_file_means_defaults_and_no_warning() -> None:
    assert load_user_providers() == (default_providers(), None)


def test_user_asn_is_added_and_beats_the_built_in_one(user_config: Path) -> None:
    write_user_file(
        user_config,
        {
            "asns": [
                {"asn": DOC_ASN, "class": "isp/residential"},
                {"asn": M247_ASN, "class": "mobile"},
            ]
        },
    )

    rules, warning = load_user_providers()

    assert warning is None
    assert classify(Owner(asn=DOC_ASN), rules) == Classification.ISP_RESIDENTIAL
    assert classify(Owner(asn=M247_ASN), rules) == Classification.MOBILE
    # The other built-in entries are still there.
    assert classify(Owner(asn=13335), rules) == Classification.PUBLIC_DNS


def test_user_keywords_are_added_to_the_built_in_ones(user_config: Path) -> None:
    write_user_file(user_config, {"keywords": {"isp/residential": ["examplenet"]}})

    rules, _ = load_user_providers()

    for org in ("EXAMPLENET", "Example Broadband"):
        assert classify(Owner(org=org), rules) == Classification.ISP_RESIDENTIAL


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        (b'{"asns": [', "Expecting"),
        (b"\xff\xfe", "decode"),
        (b'{"asn": []}', "Unknown key"),
        (b'{"asns": 5}', "must be a list"),
        (b'{"keywords": []}', "must be an object"),
        (b"[" * 100_000, "recursion"),
        # One good entry and one bad one: the whole file is ignored.
        (
            b'{"asns": [{"asn": 64500, "class": "mobile"}, {"asn": -1}]}',
            "Bad ASN",
        ),
    ],
)
def test_broken_file_gives_defaults_and_a_warning(
    user_config: Path, content: bytes, problem: str
) -> None:
    (user_config / "known_providers.json").write_bytes(content)

    rules, warning = load_user_providers()

    assert rules == default_providers()
    assert warning is not None
    assert "known_providers.json" in warning
    assert problem in warning


def test_unreadable_file_gives_a_warning(user_config: Path) -> None:
    (user_config / "known_providers.json").mkdir()

    rules, warning = load_user_providers()

    assert rules == default_providers()
    assert warning is not None


# ------------------------------------------------------------ endpoints.json

ONE = {"name": "one", "url": "https://ip.example.com"}
TWO = {"name": "two", "url": "https://ip.example.net"}
PROBE = {"name": "probe", "url": "http://probe.example.org/204"}


def test_no_endpoints_file_means_built_ins() -> None:
    assert load_user_endpoints() == (Endpoints(), None)


def test_each_key_replaces_only_its_own_built_in(user_config: Path) -> None:
    content = {"ipv4": [ONE, TWO], "captive_portal": PROBE}
    (user_config / "endpoints.json").write_text(json.dumps(content), encoding="utf-8")

    endpoints, warning = load_user_endpoints()

    assert warning is None
    assert endpoints == Endpoints(
        ipv4=(Endpoint(**ONE), Endpoint(**TWO)),
        captive_portal=Endpoint(**PROBE),
    )


def test_dns_name_and_ipv6_can_be_replaced(user_config: Path) -> None:
    content = {"ipv6": [ONE, TWO], "dns_whoami_name": "who.example.com"}
    (user_config / "endpoints.json").write_text(json.dumps(content), encoding="utf-8")

    endpoints, _ = load_user_endpoints()

    assert endpoints.ipv6 == (Endpoint(**ONE), Endpoint(**TWO))
    assert endpoints.dns_whoami_name == "who.example.com"


def url(value: str) -> dict:
    return {"ipv4": [ONE, {"name": "two", "url": value}]}


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        ([], "JSON object"),
        ({"ip4": []}, "Unknown key"),
        ({"ipv4": [ONE]}, "at least 2"),
        ({"ipv4": "https://ip.example.com"}, "at least 2"),
        ({"ipv4": [ONE, "https://ip.example.net"]}, "exactly 'name' and 'url'"),
        ({"ipv4": [ONE, {**TWO, "name": "one"}]}, "name twice"),
        ({"ipv4": [ONE, {**ONE, "name": "two"}]}, "host twice"),
        ({"ipv4": [ONE, {**TWO, "name": " "}]}, "non-empty"),
        (url("http://ip.example.net"), "https://"),
        (url("https://"), "bad host"),
        (url("https://" + "a" * 64 + ".example.com"), "two"),
        (url("https://ip.example.net:99999"), "port"),
        (url("https://ip.exa mple.net"), "two"),
        ({"captive_portal": ONE}, "http://"),
        ({"dns_whoami_name": "https://who.example.com"}, "DNS name"),
        ({"dns_whoami_name": 5}, "DNS name"),
    ],
)
def test_broken_endpoints_file_gives_built_ins_and_a_warning(
    user_config: Path, content: object, problem: str
) -> None:
    (user_config / "endpoints.json").write_text(json.dumps(content), encoding="utf-8")

    endpoints, warning = load_user_endpoints()

    assert endpoints == Endpoints()
    assert warning is not None
    assert "endpoints.json" in warning
    assert problem.lower() in warning.lower()
