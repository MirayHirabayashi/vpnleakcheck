"""Tests for saving and loading baselines. All values are made up.

The autouse `user_config` fixture points HOME at an empty folder, so nothing
here touches the real ~/.config.
"""

import json
import os
import stat
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from vpnleakcheck.baseline import (
    Baseline,
    baselines_path,
    clear_baseline,
    cut_address,
    cut_ipv6,
    load_baselines,
    read_baselines,
    save_baseline,
)

HOME = Baseline(
    saved="2026-12-30",
    ipv4="8.8.8.8",
    asn=64500,  # reserved for documentation
    org="EXAMPLE-ISP - Example ISP",
    country="NL",
    ipv6_prefix="2a02:8109:b6c0:1d00::/64",
    resolver="8.8.4.4",
    resolver_asn=64500,
)
HOTSPOT = Baseline(saved="2026-12-30", ipv4="9.9.9.9", asn=64501)


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def write_raw(text: str) -> None:
    baselines_path().write_text(text, encoding="utf-8")


@pytest.mark.parametrize(
    "address",
    [
        "2a02:8109:b6c0:1d00:1:2:3:4",
        "2a02:8109:b6c0:1d00::42",
        "2A02:8109:B6C0:1D00:FFFF:FFFF:FFFF:FFFF",
        "2a02:8109:b6c0:1d00::42%en0",
    ],
)
def test_cut_ipv6_keeps_only_the_first_64_bits(address: str) -> None:
    assert cut_ipv6(address) == "2a02:8109:b6c0:1d00::/64"


def test_cut_address_leaves_ipv4_alone() -> None:
    assert cut_address("8.8.4.4") == "8.8.4.4"
    assert cut_address("2a02:8109:b6c0:1d00::1") == "2a02:8109:b6c0:1d00::/64"


def test_no_file_means_no_baselines_and_no_warning() -> None:
    assert read_baselines() == ({}, None)


def test_save_and_load_several_names() -> None:
    save_baseline("home", HOME)
    save_baseline("phone-hotspot", HOTSPOT)

    assert load_baselines() == {"home": HOME, "phone-hotspot": HOTSPOT}


def test_saving_a_name_again_replaces_it() -> None:
    save_baseline("home", HOME)
    save_baseline("home", HOTSPOT)

    assert load_baselines() == {"home": HOTSPOT}


def test_only_the_user_can_read_the_file_and_folder(user_config: Path) -> None:
    user_config.chmod(0o755)  # created by hand, too open

    save_baseline("home", HOME)

    assert mode(user_config) == 0o700
    assert mode(baselines_path()) == 0o600


def test_missing_folder_is_created(user_config: Path) -> None:
    user_config.rmdir()

    save_baseline("home", HOME)

    assert mode(user_config) == 0o700


def test_failed_write_keeps_the_old_file_and_no_temp_file(
    user_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    save_baseline("home", HOME)

    def fail(*args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        save_baseline("home", HOTSPOT)

    assert load_baselines() == {"home": HOME}
    assert [p.name for p in user_config.iterdir()] == ["baselines.json"]


def test_clear_removes_one_name_then_the_file() -> None:
    save_baseline("home", HOME)
    save_baseline("phone-hotspot", HOTSPOT)

    assert clear_baseline("home") is True
    assert load_baselines() == {"phone-hotspot": HOTSPOT}
    assert clear_baseline("home") is False
    assert clear_baseline("phone-hotspot") is True
    assert not baselines_path().exists()


@pytest.mark.parametrize("name", ["", "a b", "../home", "x" * 33, "home\n"])
def test_bad_names_are_refused(name: str) -> None:
    with pytest.raises(ValueError, match="Bad baseline name"):
        save_baseline(name, HOME)


@pytest.mark.parametrize(
    "change",
    [
        {"saved": "yesterday"},
        {"ipv4": "192.168.0.10"},  # private: would match half the world
        {"ipv4": 134744072},
        {"asn": None},
        {"asn": True},
        {"country": "Netherlands"},
        {"ipv6_prefix": "2a02:8109:b6c0:1d00::42"},  # a full address
        {"ipv6_prefix": "2a02:8109:b6c0:1d00::42/64"},
        {"ipv6_prefix": "2a02:8109::/32"},
        {"resolver": "2a02:8109:b6c0:1d00::42"},
    ],
)
def test_bad_values_are_neither_saved_nor_loaded(change: dict) -> None:
    with pytest.raises(ValueError):
        save_baseline("home", replace(HOME, **change))
    assert not baselines_path().exists()

    entry = asdict(HOME) | change
    write_raw(json.dumps({"version": 1, "baselines": {"home": entry}}))
    baselines, warning = read_baselines()
    assert baselines == {}
    assert warning is not None


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        "[" * 100_000,
        '{"version": 2, "baselines": {}}',
        '{"version": 1, "baselines": []}',
        '{"version": 1, "baselines": {"home": {}}}',
    ],
)
def test_broken_file_warns_and_is_never_overwritten(text: str) -> None:
    write_raw(text)

    baselines, warning = read_baselines()
    assert baselines == {}
    assert warning is not None and "baselines.json" in warning

    with pytest.raises(ValueError):
        save_baseline("home", HOME)
    with pytest.raises(ValueError):
        clear_baseline("home")
    assert baselines_path().read_text(encoding="utf-8") == text
