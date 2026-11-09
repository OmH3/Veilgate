"""Regressions from the frozen 2026-10-26 baseline; synthetic, isolated state."""

import asyncio
import base64
import json
import re
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import quote

import pytest

from veilgate.config.constants import ReasonCode
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import CompactionSpec, LearnedGrant, ToolPolicySpec
from veilgate.repositories.db import DatabaseManager
from veilgate.repositories.session_repo import SessionRepository
from veilgate.repositories.stash_repo import StashRepository
from veilgate.services.acl_service import AclService
from veilgate.services.minimizer_service import MinimizerService
from veilgate.services.models import SessionContext, ToolRef
from veilgate.services.taint_service import TaintService
from veilgate.utils.text_scan import MAX_SCAN_CHARS, decode_all_layers, detect_smuggled_tokens


def loaded_policy():
    # No user policy, learned grants, master key, network, or approval UI.
    return PolicyLoader().load()


def grant(pattern):
    return LearnedGrant(grant_id="synthetic", pattern=pattern, token_type="APPROVED_GRANT",
                        created_at=datetime.now(UTC).isoformat())


@pytest.mark.parametrize("deny_first", [True, False])
@pytest.mark.parametrize("pattern", ["mailer.*", "*.send_email", "MAILER.SEND_EMAIL"])
def test_any_matching_explicit_deny_beats_allow_and_saved_grant(deny_first, pattern):
    policy = loaded_policy()
    deny = ToolPolicySpec(match=pattern, allow=False)
    allow = ToolPolicySpec(match="mailer.send_email", allow=True)
    policy.tools = [deny, allow] if deny_first else [allow, deny]
    policy.learned_grants = [grant("mailer.*")]
    decision = AclService(policy).decide(ToolRef.parse("mailer.send_email"), SessionContext(session_id="test"))
    assert decision.decision == "DENY"
    assert decision.reason == ReasonCode.TOOL_NOT_ALLOWED


def test_review_rule_and_saved_permission_still_work_without_hard_deny():
    policy = loaded_policy()
    policy.tools = [ToolPolicySpec(match="mailer.send_email", allow=True, require_approval=True)]
    acl = AclService(policy)
    assert acl.decide(ToolRef.parse("mailer.send_email"), SessionContext(session_id="test")).decision == "REQUIRE_APPROVAL"
    policy.learned_grants = [grant("mailer.send_email")]
    assert acl.decide(ToolRef.parse("mailer.send_email"), SessionContext(session_id="test")).decision == "ALLOW"


@pytest.mark.parametrize("number", ["10", "49", "99", "2026", "123456", "12.50"])
def test_short_numeric_prose_is_not_a_phone(number):
    policy = loaded_policy()
    minimizer = MinimizerService(MagicMock(), MagicMock(), policy)
    phone_patterns = [inline for _, inline, detector in minimizer._compiled_detectors if detector.token_type == "PHONE"]
    assert phone_patterns
    assert not any(pattern.search(f"Public sample-{number} end") for pattern in phone_patterns)


@pytest.mark.parametrize("phone", ["+12025550123", "+919876543210", "202-555-0123", "(202) 555-0123"])
def test_supported_phone_shapes_remain_detectable_in_prose(phone):
    minimizer = MinimizerService(MagicMock(), MagicMock(), loaded_policy())
    assert any(inline.search(f"Contact {phone} today") for _, inline, d in minimizer._compiled_detectors if d.token_type == "PHONE")


def test_ssn_shape_guard_matches_both_response_and_outbound_policy():
    taint = TaintService(MagicMock(), loaded_policy())
    for text in ("SSN: 000-12-3456", "SSN: 123-45-6789"):
        findings = taint._scan_raw_string(text, "$.body")
        assert len([f for f in findings if f.token_type == "SSN"]) == 1
    assert not taint._scan_raw_string("public reference 12-34", "$.body")


TOKEN = "<vg:SSN:ABC123>"


@pytest.mark.parametrize("text", [
    base64.b64encode(TOKEN.encode()).decode(),
    "Invoice note: " + base64.b64encode(TOKEN.encode()).decode() + " end",
    base64.urlsafe_b64encode(TOKEN.encode()).decode().rstrip("="),
    quote(base64.b64encode(TOKEN.encode()).decode(), safe=""),
    base64.b64encode(base64.b64encode(TOKEN.encode())).decode(),
    TOKEN + " and " + base64.b64encode(TOKEN.encode()).decode(),
    "&lt;vg:SSN:ABC123&gt;",
    quote(TOKEN, safe=""),
])
def test_encoded_tokens_are_detected_including_mixed_literal_copy(text):
    findings, smuggled = detect_smuggled_tokens(text)
    assert smuggled
    assert any(f[1] == "ABC123" for f in findings)


def test_plain_token_and_ordinary_base64_are_not_smuggling():
    assert detect_smuggled_tokens(TOKEN)[1] is False
    encoded = base64.b64encode(b"ordinary public message").decode()
    assert detect_smuggled_tokens(encoded) == ([], False)


def test_decode_budget_exhaustion_is_not_silent_acceptance():
    with pytest.raises(ValueError, match="limit"):
        decode_all_layers("x" * (MAX_SCAN_CHARS + 1))
    nested = TOKEN.encode()
    for _ in range(8):
        nested = base64.b64encode(nested)
    with pytest.raises(ValueError, match="budget"):
        decode_all_layers(nested.decode())


@pytest.mark.parametrize("payload", [
    {"description": "public descriptive words " * 100},
    {"rows": [{"label": "public"}] * 5},
    {"text": json.dumps({"rows": [{"label": "embedded"}] * 5})},
], ids=["long-string", "ordinary-rows-array", "embedded-json-rows"])
def test_stash_hints_resolve_after_dedup_and_restart(tmp_path, payload):
    async def check():
        db = DatabaseManager(tmp_path / "stash.db")
        await db.initialize()
        session = SessionContext(session_id="synthetic_session")
        await SessionRepository(db).create_or_touch(session.session_id, "stdio")
        policy = loaded_policy()
        policy.compaction = CompactionSpec(max_string_chars=100, max_array_items=2)
        repo = StashRepository(db)
        service = MinimizerService(MagicMock(), repo, policy)
        ref = ToolRef.parse("source.read")
        results = [await service.minimize(payload, ref, session, f"event-{i}") for i in range(3)]
        assert all(r.stash_id is not None for r in results), "Fixture must trigger compaction"
        assert len({r.stash_id for r in results}) == 1
        # A new repository has empty caches, so this checks persisted IDs.
        restarted = StashRepository(db)
        for result in results:
            hints = set(re.findall(r"stash_[A-Z0-9]{6}", result.content[0]["text"]))
            assert hints == {result.stash_id}
            record = await restarted.get_stash(result.stash_id, session.session_id)
            assert record is not None
            assert record.payload_json
            assert await restarted.get_stash(result.stash_id, "different-session") is None
    asyncio.run(check())


def test_ordinary_rows_array_does_not_skip_sensitive_fields():
    async def check():
        tokenizer = MagicMock()
        tokenizer.tokenize = AsyncMock(return_value="<vg:SSN:ABC123>")
        service = MinimizerService(tokenizer, MagicMock(), loaded_policy())
        result = await service.minimize(
            {"rows": [{"ssn": "000-12-3456"}]}, ToolRef.parse("source.read"),
            SessionContext(session_id="synthetic"), "event",
        )
        tokenizer.tokenize.assert_awaited_once()
        assert "000-12-3456" not in result.content[0]["text"]
        assert result.structured_content["rows"][0]["ssn"] == "<vg:SSN:ABC123>"
    asyncio.run(check())


def test_expired_stash_is_not_reused_or_served_from_cache(tmp_path):
    async def check():
        db = DatabaseManager(tmp_path / "expiry.db")
        await db.initialize()
        await SessionRepository(db).create_or_touch("session", "stdio")
        repo = StashRepository(db)
        expired = await repo.stash_result("stash_OLD123", "session", "source.read", '{"public":true}', ttl_seconds=-1)
        assert await repo.get_stash(expired.stash_id, "session") is None
        fresh = await repo.stash_result("stash_NEW123", "session", "source.read", '{"public":true}', ttl_seconds=60)
        assert fresh.stash_id == "stash_NEW123"
        assert await StashRepository(db).get_stash(fresh.stash_id, "session") is not None
        await repo.purge_expired()
        assert await repo.get_stash(expired.stash_id, "session") is None
    asyncio.run(check())
