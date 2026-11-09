"""Upstream error text is sanitized before it reaches a log, an audit record, the status report or a client.

Synthetic secrets only. The sanitizer is a heuristic: the last test pins down one known limit on purpose.
"""

import logging
import string
import time
from pathlib import Path
from typing import Any

import pytest
from _helpers.synthetic_secrets import API_KEY, AWS_KEY_ID, GITHUB_TOKEN, JWT, SHORT_PASSWORD
from fastmcp.exceptions import ToolError
from hypothesis import given
from hypothesis import strategies as st

from veilgate.config.client_entries import looks_like_secret
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import UpstreamSpec, VeilgatePolicy
from veilgate.config.settings import VeilgateSettings
from veilgate.exceptions.types import UpstreamUnavailableError
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext
from veilgate.services.upstream_registry import (
    STDERR_OPT_IN_LABEL,
    StderrRelay,
    UpstreamRegistry,
    classify_failure,
)
from veilgate.utils.redact import MASK, mask_url, sanitize_error_text

SK = API_KEY  # credential-shaped values are assembled at run time, see tests/_helpers/synthetic_secrets.py
GHP = GITHUB_TOKEN
AKIA = AWS_KEY_ID
SHORT = SHORT_PASSWORD
PHRASE = "correct horse battery staple"
SECRETS = [SK, GHP, AKIA, JWT, SHORT, PHRASE]


@pytest.mark.parametrize(
    ("text", "hidden", "kept"),
    [
        (f"invalid api_key={SHORT} for user bob", [SHORT], ["invalid", "api_key=" + MASK, "for user bob"]),
        (f"upstream said password: \"{PHRASE}\" is wrong", [PHRASE], ["upstream said", "is wrong"]),
        (f"401 Authorization: Bearer {SK}", [SK], ["401", "Authorization"]),
        (f"sent header Bearer {JWT}", [JWT], ["sent header"]),
        (f"Basic {AKIA}ZZ rejected", [AKIA], ["rejected"]),
        (f"connect to https://demo:{SHORT}@host.example.invalid/mcp?token={SHORT}&x=1#frag failed", [SHORT], ["host.example.invalid", "failed", "x=" + MASK]),
        (f"GET http://host.example.invalid/mcp/{GHP} returned 404", [GHP], ["host.example.invalid", "404"]),
        (f"env SECRET_KEY={SHORT} PORT=8080 started", [SHORT], ["PORT=8080", "started"]),
        (f'{{"api_key": "{SHORT}", "ok": true}}', [SHORT], ["ok"]),
        (f"token {AKIA} expired", [AKIA], ["expired"]),
        (f"client_secret='{PHRASE}'; retry", [PHRASE], ["retry"]),
        (f"cookie: session={SK}", [SK], []),
        (f"x-api-key:{SK}", [SK], []),
    ],
)
def test_secrets_in_error_text_are_masked_and_context_is_kept(text: str, hidden: list[str], kept: list[str]) -> None:
    out = sanitize_error_text(text)
    for secret in hidden:
        assert secret not in out, out
    for word in kept:
        assert word in out, out


@pytest.mark.parametrize(
    "text",
    [
        "Connection closed",
        "[WinError 2] The system cannot find the file specified",
        "KeyError: 'name'",
        "RuntimeError: Client failed to connect: refused",
        "Upstream server 'flaky' timed out after 4.0s.",
        "ToolError: Unknown tool: ping",
    ],
)
def test_ordinary_error_text_is_left_alone(text: str) -> None:
    assert sanitize_error_text(text) == text


def test_the_text_is_one_line_and_at_most_200_characters() -> None:
    out = sanitize_error_text("line one\nline two\t" + "word " * 100)
    assert "\n" not in out and "\t" not in out and len(out) <= 200


def test_urls_are_masked_for_the_screen() -> None:
    assert mask_url(f"https://u:{SHORT}@h.example.invalid:8443/mcp/{GHP}?token={SHORT}&page=2#frag") == (
        "https://***@h.example.invalid:8443/mcp/***?token=***&page=***#***"
    )
    assert mask_url("https://h.example.invalid/mcp") == "https://h.example.invalid/mcp"


@given(
    prefix=st.sampled_from(["sk-", "ghp_", "gho_", "xoxb-", "AKIA", "eyJ", "glpat-", "github_pat_"]),
    tail=st.text(alphabet=string.ascii_letters + string.digits, min_size=12, max_size=40),
    label=st.sampled_from(["", "token=", "api_key: ", "Authorization: Bearer ", "password="]),
)
def test_any_credential_shaped_string_in_an_error_is_masked(prefix: str, tail: str, label: str) -> None:
    secret = prefix + tail
    assert looks_like_secret(secret)
    assert secret not in sanitize_error_text(f"upstream failed: {label}{secret} while connecting")


def test_a_short_unlabelled_secret_survives_which_is_a_known_limit() -> None:
    """No label, no known prefix, under 20 characters: indistinguishable from ordinary text. Documented, not hidden."""
    assert SHORT in sanitize_error_text(f"the value is {SHORT} apparently")


# ── wiring: classification, registry logging, status, audit, client message ───
LEAKY = f"upstream rejected api_key={SHORT} and Bearer {SK} at https://u:{SHORT}@h.example.invalid/mcp?token={GHP}&x={AKIA}"


def assert_clean(text: str) -> None:
    for secret in (SHORT, SK, GHP, AKIA):
        assert secret not in text, text


@pytest.mark.parametrize("error", [RuntimeError(LEAKY), ConnectionError(LEAKY), ToolError(LEAKY), OSError(LEAKY)])
def test_classified_failures_carry_no_secret(error: Exception) -> None:
    failure = classify_failure("srv", error)
    assert_clean(failure.safe_message)
    assert_clean(failure.to_agent_message(correlation_id="c"))
    assert_clean(str(failure.details))


@pytest.mark.anyio
async def test_the_registry_logs_and_raises_only_sanitized_text(caplog: pytest.LogCaptureFixture) -> None:
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]))

    class Boom:
        async def __aenter__(self) -> None:
            raise RuntimeError(LEAKY)

        async def __aexit__(self, *_: object) -> None:
            return None

    registry._client = lambda *_args, **_kwargs: Boom()  # type: ignore[method-assign,assignment]
    spec = UpstreamSpec(id="srv", command="python", args=["x.py"])
    with caplog.at_level(logging.DEBUG), pytest.raises(UpstreamUnavailableError) as raised:
        await registry.list_tools_from_upstream(spec)
    assert_clean(raised.value.safe_message)
    assert_clean(caplog.text)
    with caplog.at_level(logging.DEBUG), pytest.raises(UpstreamUnavailableError) as raised_call:
        await registry.call_upstream_tool("srv", "ping", {})
    assert_clean(raised_call.value.safe_message)
    assert_clean(caplog.text)


class LeakyRegistry:
    def __init__(self, real: Any) -> None:
        self.real = real

    def __getattr__(self, name: str) -> Any:
        return getattr(self.real, name)

    async def list_tools_from_upstream(self, upstream: UpstreamSpec) -> list[dict[str, Any]]:
        if upstream.id == "bad":
            raise classify_failure("bad", RuntimeError(LEAKY))
        return [{"name": "ping", "description": "p", "inputSchema": {"type": "object", "properties": {}}}]

    async def call_upstream_tool(self, server_id: str, tool_name: str, arguments: Any) -> dict[str, Any]:  # noqa: ARG002
        raise classify_failure(server_id, ToolError(LEAKY))


@pytest.mark.anyio
async def test_status_audit_log_and_client_message_never_show_the_secret(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "version: '1'\nextends: recommended\nupstreams:\n  - id: alpha\n    command: python\n    args: [a.py]\n  - id: bad\n    command: python\n    args: [b.py]\n",
        encoding="utf-8",
    )
    loader = PolicyLoader(policy_path=policy_file)
    pipeline, _ = await create_gateway_pipeline(VeilgateSettings(policy_path=policy_file, db_path=tmp_path / "v.db"), policy=loader.load(), policy_loader=loader)
    pipeline.upstreams = LeakyRegistry(pipeline.upstreams)  # type: ignore[assignment]
    session = SessionContext(session_id="ses_s")
    await pipeline.sessions.create_or_touch("ses_s", "stdio")
    pipeline._known_sessions.add("ses_s")

    with caplog.at_level(logging.DEBUG):
        tools = await pipeline.on_list_tools(session)
        status = pipeline._handle_meta_status()
        with pytest.raises(Exception) as raised:  # noqa: PT011 - any UpstreamError
            await pipeline.on_call_tool("alpha_ping", {}, session)
    assert "veilgate_status" in [t["name"] for t in tools]
    assert_clean(status.content[0]["text"])
    assert_clean(str(status.structured_content))
    assert_clean(raised.value.to_agent_message(correlation_id="c"))  # type: ignore[attr-defined]
    rows = await pipeline.audit.audit_repo.list_events(kind="UPSTREAM")
    assert rows, "the outage and the failed call were audited"
    for row in rows:
        assert_clean(row.details_json)
    assert_clean(caplog.text)
    assert MASK in status.content[0]["text"], "the report shows that something was masked"


# ── upstream stderr: suppressed by default, opt-in content is labelled ────────
def wrap_like_a_traceback_box(text: str, width: int = 59) -> list[str]:
    """The layout a rich traceback box prints: 20 spaces of indentation, text padded to a fixed width, cut in the middle of tokens."""
    return [(" " * 20 + text[i : i + width]).ljust(width + 20) for i in range(0, len(text), width)]


def relay_output(relay: StderrRelay, caplog: pytest.LogCaptureFixture, chunks: list[str], gap: float = 0.0, wait_for: str = "UPSTREAM_STDERR") -> str:
    """Write `chunks` to the relay (with `gap` seconds between them), wait for its log line, return everything logged."""
    newline = chr(10)
    try:
        with caplog.at_level(logging.INFO):
            for chunk in chunks:
                relay.writer.write(chunk + newline)
                relay.writer.flush()
                time.sleep(gap)
            deadline = time.time() + 5
            while wait_for not in caplog.text and time.time() < deadline:
                time.sleep(0.1)
            time.sleep(0.5)
    finally:
        relay.close()
    return caplog.text


def test_by_default_upstream_stderr_content_is_never_logged_only_counts(caplog: pytest.LogCaptureFixture) -> None:
    logged = relay_output(StderrRelay("srv"), caplog, wrap_like_a_traceback_box(LEAKY))
    assert "UPSTREAM_STDERR | server=srv | output suppressed: lines=" in logged
    assert "bytes=" in logged and "VEILGATE_LOG_UPSTREAM_STDERR" in logged, "the first line says how to opt in"
    assert_clean(logged)
    assert "upstream rejected" not in logged, "not even the harmless words of the content are logged"
    assert MASK not in logged


def test_a_secret_split_across_two_bursts_of_output_is_not_logged_by_default(caplog: pytest.LogCaptureFixture) -> None:
    """Regression: output that arrives with a pause in the middle of a token (the case the opt-in masking cannot catch)."""
    half = len(GHP) // 2
    logged = relay_output(StderrRelay("srv"), caplog, [f"rejected token={GHP[:half]}", f"{GHP[half:]} and key {SK[:10]}", f"{SK[10:]}"], gap=0.6)
    assert "output suppressed" in logged
    assert GHP not in logged and GHP[:half] not in logged and GHP[half:] not in logged
    assert SK not in logged and SK[10:] not in logged
    assert "rejected" not in logged


def test_the_metadata_does_not_repeat_the_opt_in_hint_and_counts_each_burst(caplog: pytest.LogCaptureFixture) -> None:
    logged = relay_output(StderrRelay("srv"), caplog, ["one", "two", "three"], gap=0.5, wait_for="lines=1")
    suppressed = [line for line in logged.splitlines() if "output suppressed" in line]
    assert len(suppressed) >= 2 and sum("VEILGATE_LOG_UPSTREAM_STDERR" in line for line in suppressed) == 1


def test_with_the_opt_in_the_content_is_logged_masked_and_labelled_as_possibly_sensitive(caplog: pytest.LogCaptureFixture) -> None:
    logged = relay_output(StderrRelay("srv", log_content=True), caplog, wrap_like_a_traceback_box(LEAKY), wait_for=STDERR_OPT_IN_LABEL)
    assert f"{STDERR_OPT_IN_LABEL} | server=srv" in logged
    assert "OPT-IN" in STDERR_OPT_IN_LABEL and "SENSITIVE" in STDERR_OPT_IN_LABEL
    assert_clean(logged)
    assert MASK in logged and "upstream rejected" in logged


@pytest.mark.xfail(strict=True, reason="known limit of the opt-in: a secret split across two bursts of output is not recognised")
def test_opt_in_masking_does_not_catch_a_secret_split_across_bursts(caplog: pytest.LogCaptureFixture) -> None:
    half = len(AKIA) // 2
    logged = relay_output(StderrRelay("srv", log_content=True), caplog, [f"rejected {AKIA[:half]}", f"{AKIA[half:]} for user"], gap=0.6, wait_for=STDERR_OPT_IN_LABEL)
    assert AKIA[:half] not in logged and AKIA[half:] not in logged


def test_the_registry_warns_once_when_the_opt_in_is_on_and_says_nothing_otherwise(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        UpstreamRegistry(VeilgatePolicy(upstreams=[]))
    assert "UPSTREAM_STDERR_LOGGING_ENABLED" not in caplog.text
    with caplog.at_level(logging.WARNING):
        registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]), log_upstream_stderr=True)
    assert caplog.text.count("UPSTREAM_STDERR_LOGGING_ENABLED") == 1
    assert "OPT-IN" in caplog.text and "credentials" in caplog.text
    assert registry.log_upstream_stderr is True


def test_the_setting_is_off_by_default_and_documented_as_sensitive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VEILGATE_LOG_UPSTREAM_STDERR", raising=False)
    assert VeilgateSettings().log_upstream_stderr is False
    description = VeilgateSettings.model_fields["log_upstream_stderr"].description or ""
    assert "OPT-IN" in description and "SENSITIVE" in description
    monkeypatch.setenv("VEILGATE_LOG_UPSTREAM_STDERR", "true")
    assert VeilgateSettings().log_upstream_stderr is True
