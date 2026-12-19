"""Tests for clean(): untrusted text made safe to print in a terminal."""

import pytest

from vpnleakcheck.sanitize import MAX_LENGTH, clean


def test_plain_text_is_unchanged() -> None:
    assert clean("Hetzner Online GmbH, DE") == "Hetzner Online GmbH, DE"


def test_non_ascii_letters_are_kept() -> None:
    assert clean("Türk Telekom · 東京") == "Türk Telekom · 東京"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A terminal escape: ESC is dropped, the rest is harmless plain text.
        ("\x1b[2Jcleared", "[2Jcleared"),
        ("bell\x07", "bell"),
        ("nul\x00byte", "nulbyte"),
        ("del\x7f", "del"),
        # Bidi overrides would let "moc.live" display as "evil.com".
        ("evil\u202emoc.live", "evilmoc.live"),
        ("zero\u200bwidth", "zerowidth"),
    ],
)
def test_control_and_format_characters_are_dropped(text: str, expected: str) -> None:
    assert clean(text) == expected


def test_whitespace_becomes_a_space() -> None:
    # A newline could fake an extra report row; words must stay apart.
    assert clean("line one\nLEAK\tok\r") == "line one LEAK ok "


def test_long_text_is_cut_with_an_ellipsis() -> None:
    result = clean("x" * 500)

    assert len(result) == MAX_LENGTH
    assert result.endswith("…")


def test_text_at_the_limit_is_not_cut() -> None:
    assert clean("x" * MAX_LENGTH) == "x" * MAX_LENGTH


def test_custom_limit() -> None:
    assert clean("abcdef", limit=4) == "abc…"
