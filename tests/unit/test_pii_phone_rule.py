"""The phone-number detector of the global PII pack is deliberately strict.

Old rule: `^\\+?[1-9]\\d{1,14}$|<US national form>`. Its first branch accepted ANY whole value of 2 to 15 digits that does not start with 0 ("42", "1999", a price in
cents, an order count), so ordinary numbers in tool results were tokenized as PHONE and the model could not use them.
New rule: an international number needs its `+` and 10 to 15 digits in all; otherwise the value must have the ten-digit national shape (separators optional).
What the stricter rule gives up, on purpose: a bare run of 11 to 15 digits with no `+` (for example "14155550123") is no longer a phone number for this pack.
The India pack has its own detector. The prose-level behaviour (a short number inside text is not a phone; real shapes still are) is covered in
tests/test_correctness_regressions.py; this file pins the pack's own pattern, value by value.
"""

import re
from pathlib import Path

import pytest
import yaml

PACK = Path(__file__).resolve().parents[2] / "src" / "veilgate" / "packs" / "pii-global.yaml"
OLD_PATTERN = re.compile(r"^\+?[1-9]\d{1,14}$|^\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}$")


def current_pattern() -> re.Pattern[str]:
    detectors = yaml.safe_load(PACK.read_text(encoding="utf-8"))["detectors"]
    return re.compile(next(d for d in detectors if d["id"] == "phone_number")["pattern"])


@pytest.mark.parametrize("value", ["+14155550123", "+919876543210", "+442071838750", "415-555-0123", "(415) 555-0123", "415.555.0123", "415 555 0123", "4155550123"])
def test_real_phone_shapes_are_still_phones(value: str) -> None:
    assert current_pattern().search(value)


@pytest.mark.parametrize("value", ["42", "1999", "250000", "99999999", "+1234567", "+0123456789", "415-555-012", "12345678901234"])
def test_plain_numbers_and_malformed_values_are_not_phones(value: str) -> None:
    assert not current_pattern().search(value)


def india_pattern() -> re.Pattern[str]:
    detectors = yaml.safe_load(PACK.with_name("pii-india.yaml").read_text(encoding="utf-8"))["detectors"]
    return re.compile(next(d for d in detectors if d["id"] == "india_phone")["pattern"])


@pytest.mark.parametrize("value", ["+91 98765 43210", "+91-98765-43210", "+91 9876543210", "+919876543210", "98765 43210", "98765-43210", "9876543210", "09876543210"])
def test_india_phones_as_usually_written_are_phones(value: str) -> None:
    """#13: a live session returned "+91 98765 43210" in plaintext; the old India rule allowed no separator inside the ten digits."""
    assert india_pattern().search(value)


@pytest.mark.parametrize("value", ["5876543210", "98765 4321", "98765  43210", "9876 543210", "+92 98765 43210", "1999", "987654321012"])
def test_india_rule_rejects_wrong_shapes(value: str) -> None:
    assert not india_pattern().search(value)


@pytest.mark.parametrize("value", ["42", "1999", "250000", "99999999"])
def test_the_old_rule_wrongly_called_these_phones(value: str) -> None:
    assert OLD_PATTERN.search(value), "this is the false positive the stricter rule removes"
    assert not current_pattern().search(value)


def test_the_documented_loss_a_bare_eleven_digit_number_without_a_plus_is_no_longer_a_phone() -> None:
    value = "14155550123"
    assert OLD_PATTERN.search(value)
    assert not current_pattern().search(value), "a deliberate trade-off: add the '+' or use a national shape to be detected"
    assert current_pattern().search("+" + value)
