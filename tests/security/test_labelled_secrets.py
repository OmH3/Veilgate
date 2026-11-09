"""Secrets written as free text after a password-style label ("wifi_password: <value>"). Synthetic data only.

Found 2026-10-30: a structured {"wifi_password": ...} was tokenized, but the same value inside a list item or a note was not, because
key-stem rules only ran on dict keys and free text was only scanned for value shapes.

Value-boundary rules under test (see MinimizerService._redact_labelled_secrets). Where the end of a value is ambiguous it is extended,
never cut: a password may contain ", name=value", "; label: text", "&name=value" or a quote, and the text cannot say where it ends.
  * the label is the word right before ":" or "=" and must contain a secret-class stem;
  * an unquoted value runs to the end of the line;
  * a quoted value is masked between its quotes, and the quotes are kept, only when the closing quote is the last non-space
    character of the line; otherwise the whole rest of the line, quotes included, is the value;
  * trailing spaces are kept, a value never crosses a newline, and empty values, empty quotes and tokens are left alone.
Over-masking after a secret label is accepted; a leaked tail is not.
"""

import json
import re
from pathlib import Path

import pytest
from ulid import ULID

import veilgate
from veilgate.config.constants import (
    EMAIL_TOKEN_DOMAIN,
    TOKEN_PREFIX,
    TOKEN_SUFFIX,
    URL_TOKEN_PREFIX,
)
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import SensitivityClass
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext, ToolRef

SECRET = "synthetic-wifi-pass-123"
PHRASE = "correct horse battery staple"
BS = chr(92)  # a backslash, built here so no tool channel can decode it
CR = chr(13)  # a carriage return, for the CRLF cases


async def minimize(tmp_path: Path, payload: dict, *, packs: bool = True, drop_secret_rules: bool = False) -> dict:
    """Run a payload through the real minimizer. packs=False clears the key-stem rules so the built-in defaults apply.

    Only the key-stem rules are cleared: the gateway reloads every pack when no detectors are loaded.
    drop_secret_rules=True keeps the loaded key-stem rules but removes the secret-class ones.
    """
    policy = PolicyLoader().load()
    if not packs:
        policy.loaded_sensitive_keys = []
    if drop_secret_rules:
        policy.loaded_sensitive_keys = [rule for rule in policy.loaded_sensitive_keys if rule.sensitivity != SensitivityClass.SECRET]
    pipeline, _ = await create_gateway_pipeline(VeilgateSettings(db_path=tmp_path / "labelled.db"), policy=policy)
    session = SessionContext(session_id="ses_labelled")
    await pipeline.sessions.create_or_touch(session.session_id, "stdio")
    minimized = await pipeline.minimizer.minimize(payload, ToolRef(server="notes", tool="list_notes"), session, str(ULID()))
    return minimized.structured_content


def shaped(text: str) -> str:
    """Replace each minted API_KEY token with <T> so the surrounding text can be compared exactly."""
    return re.sub(r"<vg:API_KEY:[0-9A-Z]+>", "<T>", text)


def payload_for(shape: str, text: str) -> dict:
    return {"notes": ["buy milk", text]} if shape == "list_item" else {"note": text}


def value_of(shape: str, out: dict) -> str:
    return out["notes"][1] if shape == "list_item" else out["note"]


# ── the reported case ─────────────────────────────────────────────────────────
LABELLED_TEXTS = [
    f"wifi_password: {SECRET}",
    f"password={SECRET}",
    f'password: "{SECRET}"',
    f"apiKey = {SECRET}",
    f"access_token={SECRET}",
    f"Wifi Password: {SECRET}",
    f"home network, wifi_password: {SECRET}, router is in the hall",
]


@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize("text", LABELLED_TEXTS)
async def test_value_after_a_secret_label_in_free_text_is_tokenized(tmp_path: Path, shape: str, text: str) -> None:
    out = json.dumps(await minimize(tmp_path, payload_for(shape, text)))
    assert SECRET not in out
    assert "<vg:API_KEY:" in out


@pytest.mark.anyio
async def test_exact_payload_from_the_preserved_evidence(tmp_path: Path) -> None:
    out = await minimize(tmp_path, {"notes": ["buy milk", f"wifi_password: {SECRET}"]})
    assert out["notes"][0] == "buy milk"
    assert shaped(out["notes"][1]) == "wifi_password: <T>"


@pytest.mark.anyio
async def test_structured_field_behaviour_is_unchanged(tmp_path: Path) -> None:
    out = await minimize(tmp_path, {"wifi_password": SECRET, "nested": [{"wifi_password": SECRET}]})
    assert out["wifi_password"].startswith("<vg:API_KEY:")
    assert out["nested"][0]["wifi_password"].startswith("<vg:API_KEY:")


# ── value boundaries: what exactly gets masked ────────────────────────────────
BOUNDARY_CASES = [
    ("multi_word_unquoted_is_masked_whole", f"wifi_password: {PHRASE}", "wifi_password: <T>"),
    ("clean_double_quoted_value_keeps_its_quotes", f'password: "{PHRASE}"', 'password: "<T>"'),
    ("clean_single_quoted_value_keeps_its_quotes", f"password='{PHRASE}'", "password='<T>'"),
    ("clean_quoted_value_with_trailing_spaces", f'password: "{SECRET}"   ', 'password: "<T>"   '),
    ("text_after_a_closing_quote_is_masked_with_the_value", 'password: "abc" def', "password: <T>"),
    ("comma_text_after_a_closing_quote_is_masked_with_the_value", 'password: "abc", router in hall', "password: <T>"),
    ("trailing_spaces_are_kept", f"password: {SECRET}   ", "password: <T>   "),
    ("stops_at_the_end_of_the_line", f"password: {SECRET}\nsecond line stays", "password: <T>\nsecond line stays"),
    ("crlf_unquoted_keeps_the_line_ending", f"password: {SECRET}{CR}\nsecond line stays", f"password: <T>{CR}\nsecond line stays"),
    ("crlf_clean_quoted_keeps_quotes_and_line_ending", f'password: "{SECRET}"{CR}\nsecond line stays', f'password: "<T>"{CR}\nsecond line stays'),
    ("later_pairs_on_the_line_are_masked_with_it", f"user: bob; password: {SECRET}; host: db1", "user: bob; password: <T>"),
    ("second_secret_pair_is_masked_inside_the_first", f"password: {SECRET}, access_token: tok-abc-12", "password: <T>"),
    ("query_string_is_masked_to_the_end_of_the_line", f"https://example.com/?apikey={SECRET}&page=2", "https://example.com/?apikey=<T>"),
    ("json_fragment_is_masked_to_the_end_of_the_line", f'config {{"wifi_password": "{SECRET}", "ssid": "home"}}', 'config {"wifi_password": <T>'),
    ("rest_of_the_line_is_masked", f"wifi_password: {SECRET}, router is in the hall", "wifi_password: <T>"),
    ("empty_value_is_left_alone", "password:", "password:"),
    ("blank_value_is_left_alone", "password:   ", "password:   "),
    ("empty_quotes_are_left_alone", 'password: ""', 'password: ""'),
    ("a_value_on_the_next_line_is_not_swallowed", "password:\nbuy milk", "password:\nbuy milk"),
]


@pytest.mark.anyio
@pytest.mark.parametrize(("text", "expected"), [pytest.param(text, expected, id=name) for name, text, expected in BOUNDARY_CASES])
async def test_value_boundaries(tmp_path: Path, text: str, expected: str) -> None:
    assert shaped((await minimize(tmp_path, {"note": text}))["note"]) == expected


# ── ambiguous boundaries: the password itself contains delimiters or quotes ───
# Each text could be read two ways ("password S, then another pair" or "password = S, user=bob").
# The rule: the value is extended, never cut, so no fragment of the secret can leak.
# (name, text, fragments that must not appear anywhere in the output, expected shape)
AMBIGUOUS_CASES = [
    ("comma_then_name_value", f"password: {SECRET}, user=bob", [SECRET, "user=bob", "bob"], "password: <T>"),
    ("semicolon_then_label_text", f"password: {SECRET}; label: some text", [SECRET, "label: some text", "some text"], "password: <T>"),
    ("ampersand_then_name_value", f"password: {SECRET}&token=abc", [SECRET, "token=abc"], "password: <T>"),
    ("equals_colon_and_spaces_inside", "password: a=b:c d", ["a=b:c d", "c d"], "password: <T>"),
    ("several_delimiters", "wifi_password: p1, a=b; c: d & e=f", ["p1", "a=b", "c: d", "e=f"], "wifi_password: <T>"),
    ("quoted_with_delimiters_inside", f'password: "{SECRET}, user=bob; label: text"', [SECRET, "user=bob", "label: text"], 'password: "<T>"'),
    ("quote_character_inside_the_value", 'password: "abc"def"', ["abc", "def"], "password: <T>"),
    ("escaped_quote_inside_quotes", 'config "password": "abc' + BS + '"def"', ["abc", "def"], 'config "password": <T>'),
    # the ambiguous-quote leak (M1): a quoted secret that itself contains a quote followed by a space or a comma
    ("quote_followed_by_space_inside_a_quoted_secret", 'password: "abc" def"', ["abc", "def"], "password: <T>"),
    ("single_quote_followed_by_space_inside_a_quoted_secret", "password: 'abc' def'", ["abc", "def"], "password: <T>"),
    ("quote_followed_by_comma_inside_a_quoted_secret", 'password: "abc", def"', ["abc", "def"], "password: <T>"),
    ("quote_followed_by_pair_inside_a_quoted_secret", 'password: "abc", user=bob"', ["abc", "user=bob", "bob"], "password: <T>"),
]


@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize(
    ("text", "fragments", "expected"),
    [pytest.param(text, fragments, expected, id=name) for name, text, fragments, expected in AMBIGUOUS_CASES],
)
async def test_no_part_of_a_secret_with_delimiters_leaks(tmp_path: Path, text: str, fragments: list[str], expected: str, shape: str) -> None:
    out = await minimize(tmp_path, payload_for(shape, text))
    leaked = [fragment for fragment in fragments if fragment in json.dumps(out)]
    assert not leaked, f"leaked fragments: {leaked}"
    assert shaped(value_of(shape, out)) == expected


@pytest.mark.anyio
@pytest.mark.parametrize(
    "name",
    ["comma_then_name_value", "semicolon_then_label_text", "quote_character_inside_the_value", "quote_followed_by_space_inside_a_quoted_secret"],
)
async def test_no_part_of_a_secret_with_delimiters_leaks_with_default_rules_and_no_packs(tmp_path: Path, name: str) -> None:
    _, text, fragments, expected = next(case for case in AMBIGUOUS_CASES if case[0] == name)
    out = await minimize(tmp_path, {"note": text}, packs=False)
    assert not [fragment for fragment in fragments if fragment in json.dumps(out)]
    assert shaped(out["note"]) == expected


@pytest.mark.anyio
@pytest.mark.parametrize(
    "token",
    ["<vg:API_KEY:ABC123>", "vg-abc234@vault.veilgate.invalid", "https://vault.veilgate.invalid/t/abc234"],
    ids=["standard_token", "email_token", "url_token"],
)
async def test_a_value_that_is_exactly_one_existing_token_is_left_alone(tmp_path: Path, token: str) -> None:
    text = f"api_key: {token}"
    assert (await minimize(tmp_path, {"note": text}))["note"] == text


# A secret must not hide behind a token-looking start or end: only a value that IS one whole token is skipped.
TOKEN_LOOKING_CASES = [
    ("standard_token_prefix", f"password: {TOKEN_PREFIX}API_KEY:ABC123{TOKEN_SUFFIX} and the real password is {SECRET}"),
    ("url_token_prefix", f"password: {URL_TOKEN_PREFIX}abc234 and then {SECRET}"),
    ("email_token_looking_end", f"password: {SECRET} vg-abc234@{EMAIL_TOKEN_DOMAIN}"),
    ("standard_token_looking_end", f"password: {SECRET} {TOKEN_PREFIX}API_KEY:ABC123{TOKEN_SUFFIX}"),
    ("url_token_at_the_start_of_the_text", f"{URL_TOKEN_PREFIX}abc234 then password: {SECRET}"),
]
# "email_token_looking_end" and "url_token_at_the_start_of_the_text" in a string FIELD were tracked as T8: the idempotency guard in
# MinimizerService._process_dict used to skip a whole string field that ended with the email-token domain or started with the URL-token
# prefix. The guard now skips only a value that is exactly one valid token (see test_token_idempotency_guard.py).


@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize(("text",), [pytest.param(text, id=name) for name, text in TOKEN_LOOKING_CASES])
async def test_a_token_looking_start_or_end_does_not_hide_a_secret(tmp_path: Path, text: str, shape: str) -> None:
    out = await minimize(tmp_path, payload_for(shape, text))
    assert SECRET not in json.dumps(out)


@pytest.mark.anyio
async def test_text_inside_an_existing_token_is_not_treated_as_a_label(tmp_path: Path) -> None:
    """A token's type name (API_KEY) looks like a secret label; the token must stay intact and the real secret after it be masked."""
    out = (await minimize(tmp_path, {"note": f"see <vg:API_KEY:ABC123> then password: {SECRET}"}))["note"]
    assert "<vg:API_KEY:ABC123>" in out
    assert out.count("<vg:") == 2
    assert SECRET not in out


# ── false positives ───────────────────────────────────────────────────────────
@pytest.mark.anyio
@pytest.mark.parametrize(
    "text",
    [
        "Reminder: buy milk",
        "time: 10:30 today",
        "note: password reset email was sent",
        "password reset: sent",
        "set the password policy: strong",
        "my password is fine: yes",
        "see https://example.com/page?id=7 for details",
        "ratio=3:1 and a=b",
        "key: value",
    ],
)
async def test_ordinary_label_value_text_is_left_alone(tmp_path: Path, text: str) -> None:
    assert (await minimize(tmp_path, {"note": text}))["note"] == text


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Forgot password: contact admin", "Forgot password: <T>"),
        ("password: required", "password: <T>"),
        ("password_policy: strong", "password_policy: <T>"),  # same as the dict key {"password_policy": ...}: stems match by containment
    ],
)
async def test_documented_false_positives_are_masked(tmp_path: Path, text: str, expected: str) -> None:
    """Accepted over-masking: any label that contains a secret stem is treated as a secret label. Change deliberately."""
    assert shaped((await minimize(tmp_path, {"note": text}))["note"]) == expected


@pytest.mark.anyio
async def test_only_secret_class_labels_are_covered_by_this_path(tmp_path: Path) -> None:
    out = await minimize(tmp_path, {"notes": ["ssn: abc-not-shaped", "email: not-an-address", "ssn: 123-45-6789"]})
    assert out["notes"][0] == "ssn: abc-not-shaped"  # PII-class label, no value shape: out of scope for this fix
    assert out["notes"][1] == "email: not-an-address"
    assert "<vg:SSN:" in out["notes"][2]  # an SSN-shaped value is still caught by the existing shape detectors


# ── default rules without packs, and parity with dict keys ────────────────────
PARITY_LABELS = ["password", "passwd", "api_key", "apiKey", "apikey", "secret_key", "client_secret", "private_key", "bearer_token", "access_token", "auth_token"]


@pytest.mark.anyio
@pytest.mark.parametrize("packs", [True, False], ids=["with_packs", "default_rules_no_packs"])
@pytest.mark.parametrize("label", PARITY_LABELS)
async def test_a_label_in_text_is_masked_exactly_when_the_same_dict_key_is(tmp_path: Path, label: str, packs: bool) -> None:
    as_key = SECRET not in json.dumps(await minimize(tmp_path, {label: SECRET}, packs=packs))
    as_text = SECRET not in json.dumps(await minimize(tmp_path, {"note": f"{label}: {SECRET}"}, packs=packs))
    assert as_text == as_key


@pytest.mark.anyio
@pytest.mark.parametrize("label", ["password", "api_key", "access_token"])
async def test_default_rules_without_packs_mask_the_labels_they_know(tmp_path: Path, label: str) -> None:
    out = await minimize(tmp_path, {"note": f"{label}: {SECRET}"}, packs=False)
    assert shaped(out["note"]) == f"{label}: <T>"


@pytest.mark.anyio
async def test_when_packs_hold_no_secret_rule_text_and_dict_key_behave_the_same(tmp_path: Path) -> None:
    """Loaded key-stem rules without a secret-class rule: the dict-key path does not fall back to the defaults, and neither may the text path."""
    as_key = SECRET not in json.dumps(await minimize(tmp_path, {"password": SECRET}, drop_secret_rules=True))
    as_text = SECRET not in json.dumps(await minimize(tmp_path, {"note": f"password: {SECRET}"}, drop_secret_rules=True))
    assert as_text == as_key


@pytest.mark.anyio
@pytest.mark.parametrize("length", [60, 70, 120, 300])
async def test_a_long_label_is_masked_exactly_when_the_same_dict_key_is(tmp_path: Path, length: int) -> None:
    label = "x" * length + "_password"
    as_key = SECRET not in json.dumps(await minimize(tmp_path, {label: SECRET}))
    as_text = SECRET not in json.dumps(await minimize(tmp_path, {"note": f"{label}: {SECRET}"}))
    assert as_key and as_text


def test_tests_run_against_the_working_tree_source() -> None:
    """Fail loudly, instead of confusingly, when an older installed copy of veilgate shadows the source tree."""
    source_tree = Path(__file__).resolve().parents[2] / "src"
    assert Path(veilgate.__file__).resolve().is_relative_to(source_tree), f"imported {veilgate.__file__}, not {source_tree}"


# ── secrets without digits (the digit / @ / prefix gate must not hide them) ───
NO_DIGIT_TEXTS = ["wifi_password: correct-horse-battery", "password=abcdefgh", "api_key: LetterOnlyValueNoDigits"]


@pytest.mark.anyio
@pytest.mark.parametrize("packs", [True, False], ids=["with_packs", "default_rules_no_packs"])
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize("text", NO_DIGIT_TEXTS)
async def test_secret_without_digits_is_tokenized(tmp_path: Path, text: str, shape: str, packs: bool) -> None:
    value = re.split(r"[:=] ?", text, maxsplit=1)[1]
    out = await minimize(tmp_path, payload_for(shape, text), packs=packs)
    assert value not in json.dumps(out)
    assert "<vg:API_KEY:" in value_of(shape, out)


# ── documented gaps, tracked and NOT fixed here (strict xfail: they flip when someone fixes them) ──
@pytest.mark.anyio
@pytest.mark.xfail(strict=True, reason="tracked gap T1: sentence form, label and value without ':' or '='")
async def test_gap_sentence_form(tmp_path: Path) -> None:
    assert SECRET not in json.dumps(await minimize(tmp_path, {"note": f"the wifi password is {SECRET} ok"}))


@pytest.mark.anyio
@pytest.mark.xfail(strict=True, reason="tracked gap T2: label and value as two separate list elements")
async def test_gap_split_list_of_pairs(tmp_path: Path) -> None:
    assert SECRET not in json.dumps(await minimize(tmp_path, {"pairs": [["wifi_password", SECRET]]}))


@pytest.mark.anyio
@pytest.mark.xfail(strict=True, reason="tracked gap T3: the value is on the line after the label")
async def test_gap_value_on_the_next_line(tmp_path: Path) -> None:
    assert SECRET not in json.dumps(await minimize(tmp_path, {"note": f"password:{chr(10)}{SECRET}"}))
