"""The idempotency guard in MinimizerService._process_dict: skip scanning only when the WHOLE value is one valid Veilgate token.

Found 2026-10-31 (tracked as T8): the guard skipped any string field that ENDED with the email-token domain or STARTED with the URL-token
prefix, so nothing else in that field was scanned (an SSN stayed in clear). Real tokens must still be left alone (a result is never
tokenized twice); everything around a token must still be scanned. Synthetic data only.
"""

import json
from pathlib import Path

import pytest
from ulid import ULID

import veilgate
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext, ToolRef

SSN = "123-45-6789"  # synthetic, matches the SSN shape
SECRET = "synthetic-wifi-pass-123"

STANDARD_TOKEN = "<vg:API_KEY:ABC123>"
EMAIL_TOKEN = "vg-abc234@vault.veilgate.invalid"
URL_TOKEN = "https://vault.veilgate.invalid/t/abc234"
TOKENS = {"standard": STANDARD_TOKEN, "email": EMAIL_TOKEN, "url": URL_TOKEN}


async def minimize(tmp_path: Path, payload: dict) -> dict:
    pipeline, _ = await create_gateway_pipeline(VeilgateSettings(db_path=tmp_path / "guard.db"), policy=PolicyLoader().load())
    session = SessionContext(session_id="ses_guard")
    await pipeline.sessions.create_or_touch(session.session_id, "stdio")
    minimized = await pipeline.minimizer.minimize(payload, ToolRef(server="notes", tool="note"), session, str(ULID()))
    return minimized.structured_content


def payload_for(shape: str, text: str) -> dict:
    return {"notes": [text]} if shape == "list_item" else {"note": text}


def value_of(shape: str, out: dict) -> str:
    return out["notes"][0] if shape == "list_item" else out["note"]


# ── a value that IS one valid token is left alone (idempotency) ───────────────
@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize("token", TOKENS.values(), ids=TOKENS.keys())
async def test_a_value_that_is_exactly_one_valid_token_is_left_alone(tmp_path: Path, token: str, shape: str) -> None:
    assert value_of(shape, await minimize(tmp_path, payload_for(shape, token))) == token


@pytest.mark.anyio
@pytest.mark.parametrize("token", TOKENS.values(), ids=TOKENS.keys())
async def test_minimizing_twice_never_changes_a_token(tmp_path: Path, token: str) -> None:
    once = await minimize(tmp_path, {"note": token})
    assert await minimize(tmp_path, once) == once == {"note": token}


# ── everything around a token is still scanned ────────────────────────────────
SURROUNDED = [
    ("ssn_then_email_token", f"ssn {SSN} and {EMAIL_TOKEN}"),
    ("url_token_then_ssn", f"{URL_TOKEN} and ssn {SSN}"),
    ("standard_token_then_ssn", f"{STANDARD_TOKEN} then ssn {SSN}"),
    ("ssn_then_standard_token", f"ssn {SSN} then {STANDARD_TOKEN}"),
]


@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize(("text",), [pytest.param(text, id=name) for name, text in SURROUNDED])
async def test_text_around_a_token_is_still_scanned_and_the_token_is_kept(tmp_path: Path, text: str, shape: str) -> None:
    out = value_of(shape, await minimize(tmp_path, payload_for(shape, text)))
    assert SSN not in out
    assert "<vg:SSN:" in out
    token = next(token for token in TOKENS.values() if token in text)
    assert token in out, f"the real token {token} must survive unchanged"


@pytest.mark.anyio
@pytest.mark.parametrize("shape", ["list_item", "string_field"])
@pytest.mark.parametrize(
    ("text",),
    [
        pytest.param(f"password: {SECRET} {EMAIL_TOKEN}", id="labelled_secret_then_email_token"),
        pytest.param(f"{URL_TOKEN} then password: {SECRET}", id="url_token_then_labelled_secret"),
    ],
)
async def test_a_labelled_secret_next_to_a_token_is_masked_in_every_shape(tmp_path: Path, text: str, shape: str) -> None:
    assert SECRET not in json.dumps(await minimize(tmp_path, payload_for(shape, text)))


# ── look-alikes are not tokens ────────────────────────────────────────────────
@pytest.mark.anyio
@pytest.mark.parametrize(
    "lookalike",
    ["<vg:API_KEY:ABC>", "vg-abc@vault.veilgate.invalid", "https://vault.veilgate.invalid/t/ab", "<vg:api_key:ABC123>"],
    ids=["short_id", "short_email_id", "short_url_id", "lowercase_type"],
)
async def test_a_token_lookalike_does_not_hide_a_secret(tmp_path: Path, lookalike: str) -> None:
    out = value_of("string_field", await minimize(tmp_path, {"note": f"{lookalike} ssn {SSN}"}))
    assert SSN not in out


def test_tests_run_against_the_working_tree_source() -> None:
    """Fail loudly, instead of confusingly, when an older installed copy of veilgate shadows the source tree."""
    source_tree = Path(__file__).resolve().parents[2] / "src"
    assert Path(veilgate.__file__).resolve().is_relative_to(source_tree), f"imported {veilgate.__file__}, not {source_tree}"
