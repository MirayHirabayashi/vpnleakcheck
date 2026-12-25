"""The user's own settings, read from ~/.config/vpnleakcheck/.

Every file there is optional and is layered over the built-in defaults. This
tool only reads them; it never creates or changes one.
"""

from pathlib import Path

from vpnleakcheck.checks.ownership import (
    Providers,
    default_providers,
    load_providers,
    merge_providers,
)
from vpnleakcheck.sanitize import clean

PROVIDERS_FILE_NAME = "known_providers.json"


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
    except (OSError, ValueError, RecursionError) as error:
        # OSError: unreadable. ValueError: not UTF-8, not JSON, or a bad entry.
        # RecursionError: JSON nested thousands of levels deep.
        return defaults, f"ignoring {path}: {clean(str(error), limit=200)}"
    return merge_providers(defaults, user), None
