"""Make untrusted text safe to print in a terminal.

Some text we show comes from people we don't trust: a captive portal's
`Location` header (sent over plain HTTP, so anyone on the network can write
it), RIPEstat holder names (written by whoever registered the network), and
later the Wi-Fi name. Printed as is, such text could hold terminal escape
codes that recolour, rewrite or hide lines, or right-to-left overrides that
make `moc.evil` look like `live.com`.

Rich's `Text` already stops Rich markup like `[red]`, and it drops a few
control characters, but not ESC or the bidi overrides, so we clean it here.
Used for display only: `--json` keeps the raw value.
"""

import unicodedata

MAX_LENGTH = 100  # characters; long enough for a login page URL


def clean(text: str, limit: int = MAX_LENGTH) -> str:
    """`text` with control and format characters removed, cut to `limit`.

    Whitespace (tabs, newlines) becomes a plain space, so words stay apart.
    Every other character in Unicode's "C" (other) category is dropped: control
    characters such as ESC, format characters such as the bidi overrides and
    zero-width spaces, and private-use or unassigned code points. Text longer
    than `limit` ends in `…`.
    """
    kept = []
    for char in text:
        if char.isspace():
            kept.append(" ")
        elif not unicodedata.category(char).startswith("C"):
            kept.append(char)
    result = "".join(kept)
    if len(result) > limit:
        result = result[: limit - 1] + "…"
    return result
