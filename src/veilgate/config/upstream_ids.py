"""Turn a client's server name into a valid, unique upstream id (`^[a-z][a-z0-9]{1,23}$`)."""

import re
from collections.abc import Collection

MAX_ID_LENGTH = 24


def make_upstream_id(name: str, taken: Collection[str] = ()) -> str:
    """Return a valid id for `name` that is not in `taken`; a clash gets a numeric suffix (`notes`, `notes2`, `notes3`).

    Lowercases and drops every character outside a-z and 0-9 (so no underscore, which would break tool-name parsing), prefixes `s`
    when the result does not start with a letter, pads a single character, truncates to 24 characters. The same name and `taken`
    always give the same id.
    """
    base = re.sub(r"[^a-z0-9]", "", name.lower()) or "upstream"
    if not base[0].isalpha():
        base = "s" + base
    if len(base) < 2:
        base += "x"
    base = base[:MAX_ID_LENGTH]
    candidate = base
    for n in range(2, len(taken) + 3):
        if candidate not in taken:
            return candidate
        suffix = str(n)
        candidate = base[: MAX_ID_LENGTH - len(suffix)] + suffix
    return candidate
