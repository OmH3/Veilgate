"""Secrets in free text and raw files, found by the filesystem-server test round. All values are fake."""

import json
from pathlib import Path
from typing import Any

import pytest

from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext, ToolRef

NL = chr(10)
KEY_LINES = ["MIIFAKEKEYBODYLINEONE0123456789abcdefABCDEF", "MIIFAKEKEYBODYLINETWO9876543210fedcbaFEDCBA"]
PEM = NL.join(["-----BEGIN PRIVATE KEY-----", *KEY_LINES, "-----END PRIVATE KEY-----"])
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLWJvdCJ9.FAKEJWTSIGNATURE0123456789abcdef"
SLACK = "xoxb-" + "123456789012-123456789012-FAKEfakeFAKEfakeFAKEfake"


async def _minimized(tmp_path: Path, text: str) -> str:
    pipeline, _ = await create_gateway_pipeline(VeilgateSettings(db_path=tmp_path / "t.db"), policy=PolicyLoader().load())
    session = SessionContext(session_id="ses_free_text")
    await pipeline.sessions.create_or_touch(session.session_id, "stdio")
    result = await pipeline.minimizer.minimize(
        raw_payload={"content": text}, ref=ToolRef(server="filesystem", tool="read_text_file"), session=session, event_id="evt_1"
    )
    payload: Any = result.structured_content if result.structured_content is not None else result.content
    return json.dumps(payload)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("text", "hidden", "token_type"),
    [
        (PEM, KEY_LINES, "PRIVATE_KEY"),
        ("private_key: " + PEM, KEY_LINES, "PRIVATE_KEY"),
        (NL.join(["-----BEGIN RSA PRIVATE KEY-----", *KEY_LINES]), KEY_LINES, "PRIVATE_KEY"),
        ("Session token for the bot:" + NL + JWT, ["FAKEJWTSIGNATURE", "eyJzdWIiOiJmYWtlLWJvdCJ9"], "JWT"),
        (JWT, ["FAKEJWTSIGNATURE"], "JWT"),
        ("AWS_SECRET_ACCESS_KEY=fakeAwsSecretAccessKeyZZ/ABCDEFGHIJ1234", ["fakeAwsSecretAccessKeyZZ"], "API_KEY"),
        ("Corporate card on file: 4242 4242 4242 4242 expiry 12/30", ["4242 4242 4242 4242"], "CREDIT_CARD"),
        ("card 4242-4242-4242-4242 on file", ["4242-4242-4242-4242"], "CREDIT_CARD"),
        ("Please wire the refund to account 4400123456789 for Asha.", ["4400123456789"], "BANK_ACCOUNT"),
        ("Account number: 4400123456780", ["4400123456780"], "BANK_ACCOUNT"),
        ("use routing 123456789 for Asha Rao", ["123456789"], "BANK_ROUTING"),
        ("slack hook " + SLACK, ["FAKEfakeFAKEfake"], "API_KEY"),
        ("db at postgres://app_admin:Fake-Passw0rd-URL-4417@db.internal.example:5432/payments", ["Fake-Passw0rd-URL-4417"], ""),
    ],
)
async def test_secret_in_free_text_is_masked(tmp_path: Path, text: str, hidden: list[str], token_type: str) -> None:
    out = await _minimized(tmp_path, text)
    for value in hidden:
        assert value not in out
    if token_type:
        assert f"<vg:{token_type}:" in out


@pytest.mark.anyio
@pytest.mark.parametrize(
    "text",
    [
        "Meeting moved to 2026 12 05 at 10 30, room 4.",
        "Order 4400123456789 shipped; tracking id 1234 5678 9012 3456.",
        "The account was opened in 2019 and has 3 users.",
        "Routing the request through region eu-west-1 took 120 ms.",
        "See https://example.com/docs/page for details: section 12.",
        "-----BEGIN CERTIFICATE-----" + NL + "MIIFAKECERTBODY" + NL + "-----END CERTIFICATE-----",
        "DB_USER=app_admin",
    ],
)
async def test_harmless_text_is_left_alone(tmp_path: Path, text: str) -> None:
    assert "<vg:" not in await _minimized(tmp_path, text)


@pytest.mark.anyio
@pytest.mark.parametrize("prefix", ["token for the release job: ", ""])
async def test_a_token_longer_than_a_library_pattern_leaves_no_tail(tmp_path: Path, prefix: str) -> None:
    long_token = "ghp_" + "Q" * 36 + "TAILZZ"
    out = await _minimized(tmp_path, prefix + long_token)
    assert "TAILZZ" not in out
    assert "<vg:" in out
