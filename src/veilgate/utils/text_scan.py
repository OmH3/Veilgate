"""Text normalization, entity unescaping, and encoded token smuggling detection."""

import base64
import binascii
import html
import json
import re
import urllib.parse
from collections import Counter

from veilgate.config.constants import (
    EMAIL_TOKEN_REGEX,
    TOKEN_REGEX,
    URL_TOKEN_REGEX,
)

MAX_SCAN_CHARS = 1_048_576
MAX_DECODE_LAYERS = 4
MAX_DECODE_VARIANTS = 64
MAX_BASE64_CHARS = 65_536
MAX_DECODED_CHARS = 4 * MAX_SCAN_CHARS
_BASE64_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])"
)


def decode_all_layers(raw_text: str) -> list[str]:
    """Bounded normalization of text encodings, including embedded Base64.

    Limit exhaustion raises ValueError: the gateway fails closed rather than
    treating uninspected text as clean. Supports UTF-8 text, not arbitrary binary.
    """
    if len(raw_text) > MAX_SCAN_CHARS:
        raise ValueError("Token scan input exceeds the inspection limit")
    variants = [raw_text]
    seen = {raw_text}
    queue = [(raw_text, 0)]
    total_chars = len(raw_text)

    def add(value: str, depth: int) -> None:
        nonlocal total_chars
        if value in seen:
            return
        if (depth > MAX_DECODE_LAYERS or len(variants) >= MAX_DECODE_VARIANTS
                or total_chars + len(value) > MAX_DECODED_CHARS):
            raise ValueError("Token decoding exceeds the inspection budget")
        seen.add(value)
        total_chars += len(value)
        variants.append(value)
        queue.append((value, depth))

    for text, depth in queue:
        add(html.unescape(text), depth + 1)
        add(urllib.parse.unquote(text), depth + 1)
        add(urllib.parse.unquote_plus(text), depth + 1)
        if "\\" in text:
            try:
                decoded_json = json.loads(f'"{text}"')
            except (ValueError, TypeError):
                pass
            else:
                add(decoded_json, depth + 1)
        for match in _BASE64_CANDIDATE.finditer(text):
            candidate = match.group(1)
            if len(candidate) > MAX_BASE64_CHARS:
                raise ValueError("Base64 candidate exceeds the inspection limit")
            try:
                decoded = base64.b64decode(
                    candidate + "=" * (-len(candidate) % 4), altchars=b"-_", validate=True,
                ).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if decoded:
                # Keep surrounding prose so standalone-vs-embedded semantics
                # survive decoding. Each candidate is inspected independently.
                add(text[:match.start()] + decoded + text[match.end():], depth + 1)
    return variants


def scan_text_for_tokens(text: str) -> list[tuple[str, str, str, bool]]:
    """Scan raw string for standard, email, and URL token patterns.

    Returns:
        List of (rendered, token_id, token_type, is_standalone).
    """
    findings: list[tuple[str, str, str, bool]] = []

    # Standard pattern: <vg:TYPE:ID>
    for match in TOKEN_REGEX.finditer(text):
        rendered = match.group(0)
        t_type = match.group(1)
        t_id = match.group(2)
        is_standalone = (text.strip() == rendered)
        findings.append((rendered, t_id, t_type, is_standalone))

    # Email pattern: vg-[base32]@vault.veilgate.invalid
    for match in EMAIL_TOKEN_REGEX.finditer(text):
        rendered = match.group(0)
        t_id = match.group(1).upper()
        is_standalone = (text.strip().lower() == rendered.lower())
        findings.append((rendered, t_id, "EMAIL", is_standalone))

    # URL pattern: https://vault.veilgate.invalid/t/[base32]
    for match in URL_TOKEN_REGEX.finditer(text):
        rendered = match.group(0)
        t_id = match.group(1).upper()
        is_standalone = (text.strip().lower() == rendered.lower())
        findings.append((rendered, t_id, "URL", is_standalone))

    return findings


def detect_smuggled_tokens(raw_text: str) -> tuple[list[tuple[str, str, str, bool]], bool]:
    """Detect tokens in text, identifying whether tokens were concealed via encoded smuggling.

    Returns:
        Tuple of (all_findings, is_encoded_smuggling).
        is_encoded_smuggling is True if tokens are found in decoded/unescaped layers
        but were absent in the literal raw_text (Attack A6 defense).
    """
    raw_findings = scan_text_for_tokens(raw_text)
    raw_counts = Counter(f[0] for f in raw_findings)

    all_variants = decode_all_layers(raw_text)
    decoded_findings: list[tuple[str, str, str, bool]] = list(raw_findings)
    smuggled = False

    for variant in all_variants[1:]:
        variant_findings = scan_text_for_tokens(variant)
        counts = Counter(f[0] for f in variant_findings)
        # A literal token must not disguise an additional encoded copy of itself.
        if any(count > raw_counts[rendered] for rendered, count in counts.items()):
            smuggled = True
        for vf in variant_findings:
            if vf not in decoded_findings:
                decoded_findings.append(vf)

    return decoded_findings, smuggled
