"""W4: a failing upstream is visible, healthy upstreams keep serving, and nothing ever routes around the gateway.

In-process tests with fake registries and real FakeMCP/stdio-free doubles; the end-to-end behaviour over real servers is covered by
the development evidence (kept outside this repository) Synthetic data only.
"""

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp.exceptions import ToolError
from typer.testing import CliRunner

from veilgate.cli import app
from veilgate.config.constants import ReasonCode
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import UpstreamSpec, VeilgatePolicy
from veilgate.config.settings import VeilgateSettings
from veilgate.exceptions.types import (
    UpstreamProtocolError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
)
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext
from veilgate.services.upstream_registry import (
    UpstreamRegistry,
    classify_failure,
    is_application_error,
    short_reason,
)

runner = CliRunner()
SRC = Path(__file__).resolve().parents[2] / "src"


class FakeConnectionClosedError(Exception):
    code = -32000


class FakeServerError(Exception):
    code = -32601


def spec(upstream_id: str, *, command: str = "python", args: list[str] | None = None) -> UpstreamSpec:
    return UpstreamSpec(id=upstream_id, command=command, args=args if args is not None else ["server.py"])


# ── classification ────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (FileNotFoundError("[WinError 2] The system cannot find the file specified"), UpstreamUnavailableError),
        (RuntimeError("Client failed to connect: refused"), UpstreamUnavailableError),
        (FakeConnectionClosedError("Connection closed"), UpstreamUnavailableError),
        (ConnectionRefusedError("refused"), UpstreamUnavailableError),
        (FakeServerError("Unknown tool"), UpstreamProtocolError),
    ],
)
def test_failures_are_classified_as_unavailable_or_a_server_error(error: Exception, expected: type) -> None:
    result = classify_failure("srv", error)
    assert isinstance(result, expected)
    assert result.details["server_id"] == "srv"


def test_a_tool_error_is_an_application_error_not_an_outage() -> None:
    assert is_application_error(ToolError("the tool failed"))
    assert not is_application_error(OSError("boom"))
    assert not is_application_error(FakeConnectionClosedError("Connection closed"))


def test_the_reason_is_one_short_line() -> None:
    reason = short_reason(RuntimeError("line one\nline two " + "x" * 500))
    assert "\n" not in reason and len(reason) <= 200 and reason.startswith("RuntimeError: line one line two")


# ── pipeline with a registry that fails on demand ─────────────────────────────
class FlakyRegistry:
    """Wraps the real registry: listed tools and call results come from tables; failures are raised on demand."""

    def __init__(self, real: Any) -> None:
        self.real = real
        self.broken: dict[str, Exception] = {}
        self.delay: dict[str, float] = {}
        self.calls: list[tuple[str, str]] = []
        self.listed: list[str] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.real, name)

    async def list_tools_from_upstream(self, upstream: UpstreamSpec) -> list[dict[str, Any]]:
        self.listed.append(upstream.id)
        await asyncio.sleep(self.delay.get(upstream.id, 0))
        if upstream.id in self.broken:
            raise self.broken[upstream.id]
        return [{"name": "ping", "description": "p", "inputSchema": {"type": "object", "properties": {}}}]

    async def call_upstream_tool(self, server_id: str, tool_name: str, arguments: Any) -> dict[str, Any]:  # noqa: ARG002
        self.calls.append((server_id, tool_name))
        if server_id in self.broken:
            raise self.broken[server_id]
        return {"content": [{"type": "text", "text": '{"pong": "ok"}'}], "structured_content": {"pong": server_id}, "is_error": False}


async def make_pipeline(tmp_path: Path, ids: list[str]) -> tuple[Any, FlakyRegistry]:
    policy_file = tmp_path / "policy.yaml"
    lines = ["version: '1'", "extends: recommended", "upstreams:"]
    for upstream_id in ids:
        lines += [f"  - id: {upstream_id}", "    command: python", "    args: [server.py]"]
    policy_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    loader = PolicyLoader(policy_path=policy_file)
    pipeline, _ = await create_gateway_pipeline(VeilgateSettings(policy_path=policy_file, db_path=tmp_path / "v.db"), policy=loader.load(), policy_loader=loader)
    registry = FlakyRegistry(pipeline.upstreams)
    pipeline.upstreams = registry  # type: ignore[assignment]
    await pipeline.sessions.create_or_touch("ses_w4", "stdio")
    pipeline._known_sessions.add("ses_w4")
    return pipeline, registry


def names(tools: list[dict[str, Any]]) -> list[str]:
    return sorted(t["name"] for t in tools)


@pytest.mark.anyio
async def test_one_failing_upstream_does_not_hide_the_healthy_ones_and_is_reported(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "bad", "beta"])
    registry.broken["bad"] = UpstreamUnavailableError("bad", "Upstream server 'bad' is unavailable: boom")
    session = SessionContext(session_id="ses_w4")
    tools = names(await pipeline.on_list_tools(session))
    assert "alpha_ping" in tools and "beta_ping" in tools and "veilgate_status" in tools
    assert not any(t.startswith("bad_") for t in tools)
    status = pipeline._handle_meta_status()
    assert status.structured_content is not None
    assert [(u["id"], u["reason"]) for u in status.structured_content["unavailable"]] == [("bad", "UPSTREAM_UNAVAILABLE")]
    rows = await pipeline.audit.audit_repo.list_events(kind="UPSTREAM")
    assert [(r.reason, "bad" in r.details_json) for r in rows] == [("UPSTREAM_UNAVAILABLE", True)]


@pytest.mark.anyio
async def test_upstreams_are_probed_at_the_same_time(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "beta", "gamma"])
    registry.delay.update({"alpha": 0.4, "beta": 0.4, "gamma": 0.4})
    start = asyncio.get_running_loop().time()
    await pipeline.on_list_tools(SessionContext(session_id="ses_w4"))
    assert asyncio.get_running_loop().time() - start < 0.9, "three 0.4 s probes took about 0.4 s, not 1.2 s"


@pytest.mark.anyio
async def test_a_timeout_marks_the_upstream_down_and_the_others_still_list(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "slow"])
    registry.broken["slow"] = UpstreamTimeoutError("slow", 4.0)
    tools = names(await pipeline.on_list_tools(SessionContext(session_id="ses_w4")))
    assert "alpha_ping" in tools and "veilgate_status" in tools
    assert pipeline.upstreams.health["slow"].reason == ReasonCode.UPSTREAM_TIMEOUT


@pytest.mark.anyio
async def test_a_recovered_upstream_is_listed_again_and_the_status_tool_goes_away(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "bad"])
    registry.broken["bad"] = UpstreamUnavailableError("bad", "down")
    session = SessionContext(session_id="ses_w4")
    assert "veilgate_status" in names(await pipeline.on_list_tools(session))
    registry.broken.clear()
    tools = names(await pipeline.on_list_tools(session))
    assert "bad_ping" in tools and "veilgate_status" not in tools
    assert not pipeline.upstreams.unavailable()


@pytest.mark.anyio
async def test_a_failed_call_is_an_explicit_error_audited_and_marks_an_outage(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "bad"])
    session = SessionContext(session_id="ses_w4")
    await pipeline.on_list_tools(session)
    registry.broken["bad"] = UpstreamUnavailableError("bad", "Upstream server 'bad' is unavailable: connection closed")
    with pytest.raises(UpstreamUnavailableError) as raised:
        await pipeline.on_call_tool("bad_ping", {}, session)
    assert raised.value.reason == ReasonCode.UPSTREAM_UNAVAILABLE
    assert "bad" in pipeline.upstreams.health
    kinds = [(r.reason, r.qualified_ref) for r in await pipeline.audit.audit_repo.list_events(kind="UPSTREAM")]
    assert ("UPSTREAM_UNAVAILABLE", "bad.ping") in kinds, "the failed call is audited"
    result = await pipeline.on_call_tool("alpha_ping", {}, session)
    assert result.structured_content is not None and result.structured_content["pong"] == "alpha"
    registry.broken.clear()
    await pipeline.on_call_tool("bad_ping", {}, session)
    assert "bad" not in pipeline.upstreams.health, "a successful call is a recovery"
    assert any(r.reason == "OK" and "recovered" in r.details_json for r in await pipeline.audit.audit_repo.list_events(kind="UPSTREAM"))


@pytest.mark.anyio
async def test_an_error_the_server_answered_with_is_not_an_outage(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha"])
    session = SessionContext(session_id="ses_w4")
    await pipeline.on_list_tools(session)
    registry.broken["alpha"] = UpstreamProtocolError("alpha", "Upstream call error: ToolError: the tool failed")
    with pytest.raises(UpstreamProtocolError):
        await pipeline.on_call_tool("alpha_ping", {}, session)
    assert not pipeline.upstreams.unavailable()


@pytest.mark.anyio
async def test_the_status_tool_can_be_called_and_reports_who_is_down(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "bad"])
    registry.broken["bad"] = UpstreamUnavailableError("bad", "down")
    session = SessionContext(session_id="ses_w4")
    await pipeline.on_list_tools(session)
    result = await pipeline.on_call_tool("veilgate_status", {}, session)
    assert "bad: UPSTREAM_UNAVAILABLE" in result.content[0]["text"]
    assert registry.calls == [], "the status tool never touches an upstream"


@pytest.mark.anyio
async def test_a_failure_never_triggers_any_other_route_to_the_server(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["bad"])
    registry.broken["bad"] = UpstreamUnavailableError("bad", "down")
    session = SessionContext(session_id="ses_w4")
    await pipeline.on_list_tools(session)
    with pytest.raises(UpstreamUnavailableError):
        await pipeline.on_call_tool("bad_ping", {}, session)
    assert registry.calls == [("bad", "ping")], "exactly the one configured attempt, no retry through another path"
    assert registry.listed == ["bad"]


@pytest.mark.anyio
async def test_a_policy_reload_that_removes_an_upstream_forgets_its_outage(tmp_path: Path) -> None:
    pipeline, registry = await make_pipeline(tmp_path, ["alpha", "bad"])
    registry.broken["bad"] = UpstreamUnavailableError("bad", "down")
    session = SessionContext(session_id="ses_w4")
    await pipeline.on_list_tools(session)
    assert "bad" in pipeline.upstreams.health
    (tmp_path / "policy.yaml").write_text("version: '1'\nextends: recommended\nupstreams:\n  - id: alpha\n    command: python\n    args: [server.py]\n", encoding="utf-8")
    await pipeline.on_list_tools(session)
    assert "bad" not in pipeline.upstreams.health


# ── the real registry ─────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_an_unusable_spec_is_unavailable_not_an_empty_list() -> None:
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]))
    for bad in (UpstreamSpec(id="noargs", command="python"), UpstreamSpec(id="nothing")):
        with pytest.raises(UpstreamUnavailableError, match="no usable command or url"):
            await registry.list_tools_from_upstream(bad)


@pytest.mark.anyio
async def test_a_command_that_does_not_exist_is_unavailable_quickly() -> None:
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]), default_timeout_seconds=20)
    with pytest.raises(UpstreamUnavailableError, match="unavailable"):
        await registry.list_tools_from_upstream(spec("ghost", command="veilgate-no-such-command-xyz"))


def test_mark_down_and_up_report_transitions() -> None:
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]))
    down = UpstreamUnavailableError("s", "x")
    assert registry.mark_down("s", down) is True
    assert registry.mark_down("s", down) is False, "the same outage is not new again"
    since = registry.health["s"].since
    registry.mark_down("s", down)
    assert registry.health["s"].since == since
    assert registry.mark_down("s", UpstreamTimeoutError("s", 1.0)) is True, "a different reason is a new event"
    assert registry.mark_up("s") is True and registry.mark_up("s") is False


# ── validate --check-upstreams ────────────────────────────────────────────────
GOOD = '''
import sys
from fastmcp import FastMCP
mcp = FastMCP("good")
@mcp.tool()
def ping() -> dict:
    return {"pong": 1}
mcp.run()
'''


def cli(*args: str) -> subprocess.CompletedProcess[str]:
    """The real CLI in its own process (the click test runner replaces stderr, which stdio servers need)."""
    return subprocess.run(
        [sys.executable, "-c", "from veilgate.cli import app; app()", *args],
        capture_output=True,
        text=True,
        timeout=180,
        env={**os.environ, "PYTHONPATH": str(SRC)},
    )


def test_validate_check_upstreams_reports_per_server_and_fails_when_one_fails(tmp_path: Path) -> None:
    good = tmp_path / "good_server.py"
    good.write_text(GOOD, encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: '1'\nextends: recommended\nupstreams:\n"
        f"  - id: good\n    command: {sys.executable}\n    args: ['{good.as_posix()}']\n"
        "  - id: ghost\n    command: veilgate-no-such-command-xyz\n    args: [x]\n",
        encoding="utf-8",
    )
    result = cli("validate", "--config", str(policy), "--check-upstreams", "--upstream-timeout", "30")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "PASS good: 1 tools" in result.stdout
    assert "FAIL ghost: UPSTREAM_UNAVAILABLE" in result.stdout
    plain = runner.invoke(app, ["validate", "--config", str(policy)])
    assert plain.exit_code == 0 and "PASS" not in plain.output, "plain validate stays offline"
    only_good = tmp_path / "only_good.yaml"
    only_good.write_text(f"version: '1'\nextends: recommended\nupstreams:\n  - id: good\n    command: {sys.executable}\n    args: ['{good.as_posix()}']\n", encoding="utf-8")
    ok = cli("validate", "--config", str(only_good), "--check-upstreams", "--upstream-timeout", "30")
    assert ok.returncode == 0 and "PASS good" in ok.stdout
