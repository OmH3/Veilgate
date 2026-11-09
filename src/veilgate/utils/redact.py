"""Scrub secrets out of text that comes from an upstream server or its transport, before it reaches a log, an audit record, the
status report or a client.

This is a best-effort heuristic, not a guarantee. It leans towards masking (it can hide harmless text such as a long hex id), but it
only recognises what it is told to look for: credentials after a label, in a url, after an auth scheme, with a known prefix, or long
and mixed. Anything else, for example a short secret with no label, passes through unchanged. It is meant for error text, which is
free-form and out of the gateway's control; text that must never contain secrets (upstream stderr) is suppressed instead.
"""

import re

from veilgate.config.client_entries import looks_like_secret

MASK = "***"
MAX_ERROR_LENGTH = 200

_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s'\"<>)\]}]+")
_AUTH_SCHEME = re.compile(r"\b(Bearer|Basic|Token|Digest|Negotiate)\s+[A-Za-z0-9._~+/=\-]{6,}", re.IGNORECASE)
_LABELLED_VALUE = re.compile(
    r"""(?P<key>[A-Za-z0-9_.\-]*(?:token|secret|passw\w*|pwd|key|auth\w*|bearer|credential\w*|cookie|session\w*|signature)[A-Za-z0-9_.\-]*)"""
    r"""(?P<sep>["']?\s*[:=]\s*)(?P<value>"[^"]*"|'[^']*'|[^\s,;&)}\]]+)""",
    re.IGNORECASE,
)
_WORD = re.compile(r"[A-Za-z0-9_\-.~%+/=]{8,}")


def mask_url(url: str) -> str:
    """A url for the screen: user info, every query value, the fragment and credential-shaped path segments are hidden."""
    scheme, separator, rest = url.partition("://")
    if not separator:
        return MASK
    authority, slash, tail = rest.partition("/")
    path_and_query, hash_mark, fragment = tail.partition("#")
    path, question, query = path_and_query.partition("?")
    if "@" in authority:
        authority = f"{MASK}@{authority.rsplit('@', 1)[1]}"
    path = "/".join(MASK if looks_like_secret(segment) else segment for segment in path.split("/"))
    pairs = [piece for piece in query.split("&") if piece]
    query = "&".join(f"{piece.split('=', 1)[0]}={MASK}" if "=" in piece else piece for piece in pairs)
    return f"{scheme}://{authority}{slash}{path}{question}{query}{hash_mark}{MASK if fragment else ''}"


def _mask_labelled(match: re.Match[str]) -> str:
    key = match.group("key")
    if key.lower().endswith(("error", "exception")):  # `KeyError: 'x'` is a type name, not a secret label
        return match.group(0)
    return f"{key}{match.group('sep')}{MASK}"


def sanitize_error_text(text: str, limit: int = MAX_ERROR_LENGTH) -> str:
    """One line, secrets masked, at most `limit` characters. Masks urls (user info, query values, fragment, credential-shaped path
    segments), auth schemes (`Bearer ...`), `label=value` pairs whose label names a credential, and credential-shaped words."""
    text = _URL.sub(lambda m: mask_url(m.group(0)), " ".join(text.split()))
    text = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)} {MASK}", text)
    text = _LABELLED_VALUE.sub(_mask_labelled, text)
    text = _WORD.sub(lambda m: MASK if looks_like_secret(m.group(0)) else m.group(0), text)
    return text[:limit]

