"""W9h: the stdio upstreams are started before the client's first request, so the first `tools/list` does not have to spawn them.

Claude Code allows a stdio server's start-up about 30 s but a `tools/list` only about 4 s (measured with `claude mcp list`, the development evidence (kept outside this repository), and the first
`tools/list` used to spawn every upstream. Synthetic data only.
"""

import asyncio
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import veilgate.cli as cli_module
import veilgate.services.upstream_registry as registry_module
from veilgate.cli import app
from veilgate.config.policy_models import Transport, UpstreamSpec, VeilgatePolicy
from veilgate.config.settings import VeilgateSettings
from veilgate.exceptions.types import UpstreamUnavailableError
from veilgate.services.upstream_registry import UpstreamRegistry

runner = CliRunner()
STUB = '''from fastmcp import FastMCP

mcp = FastMCP("stub")


@mcp.tool()
def ping() -> str:
    return "pong"


mcp.run()
'''


def registry(*specs: UpstreamSpec) -> UpstreamRegistry:
    return UpstreamRegistry(policy=VeilgatePolicy(upstreams=list(specs)), default_timeout_seconds=30.0, log_upstream_stderr=False)


def stdio(name: str) -> UpstreamSpec:
    return UpstreamSpec(id=name, transport=Transport.STDIO, command="unused")


def probes(monkeypatch: pytest.MonkeyPatch, reg: UpstreamRegistry, behaviour: dict[str, Any]) -> list[str]:
    """Replace the registry's per-upstream read: `behaviour[id]` is a delay in seconds, or an exception to raise. Returns the ids read, in call order."""
    seen: list[str] = []

    async def fake(spec: UpstreamSpec) -> list[dict[str, Any]]:
        seen.append(spec.id)
        what = behaviour.get(spec.id, 0.0)
        if isinstance(what, BaseException):
            raise what
        await asyncio.sleep(what)
        return [{"name": "t"}]

    monkeypatch.setattr(reg, "list_tools_from_upstream", fake)
    return seen


@pytest.mark.anyio
async def test_only_stdio_upstreams_are_started_and_all_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = registry(stdio("one"), stdio("two"), UpstreamSpec(id="remote", transport=Transport.HTTP, url="http://127.0.0.1:9/mcp"))
    seen = probes(monkeypatch, reg, {"one": 0.3, "two": 0.3})
    started = time.monotonic()
    await reg.warm_up(5.0)
    assert sorted(seen) == ["one", "two"] and time.monotonic() - started < 0.55  # in parallel: not 0.3 + 0.3


@pytest.mark.anyio
async def test_a_failing_upstream_is_neither_raised_nor_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = registry(stdio("good"), stdio("broken"), stdio("odd"))
    probes(monkeypatch, reg, {"broken": UpstreamUnavailableError("broken", "cannot start"), "odd": RuntimeError("secret missing")})
    await reg.warm_up(5.0)
    assert reg.health == {} and reg.unavailable() == []  # tools/list probes again and records the outage


@pytest.mark.anyio
async def test_an_upstream_that_is_too_slow_is_cut_off_at_the_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = registry(stdio("fast"), stdio("hung"))
    probes(monkeypatch, reg, {"hung": 60.0})
    started = time.monotonic()
    await reg.warm_up(0.3)
    assert time.monotonic() - started < 3.0
    assert reg.health == {}


@pytest.mark.parametrize("budget", [0.0, -1.0])
@pytest.mark.anyio
async def test_a_budget_of_zero_turns_it_off(monkeypatch: pytest.MonkeyPatch, budget: float) -> None:
    reg = registry(stdio("one"))
    seen = probes(monkeypatch, reg, {})
    logged: list[str] = []
    monkeypatch.setattr(registry_module.logger, "info", logged.append)
    monkeypatch.setattr(registry_module.logger, "warning", logged.append)
    await reg.warm_up(budget)
    assert seen == [] and logged == []  # not even started and cancelled: nothing happened at all


@pytest.mark.anyio
async def test_a_real_stdio_upstream_is_running_afterwards_so_the_next_read_is_fast(tmp_path: Path) -> None:
    script = tmp_path / "stub_server.py"
    script.write_text(STUB, encoding="utf-8")
    reg = registry(UpstreamSpec(id="stub", transport=Transport.STDIO, command=sys.executable, args=[str(script)]))
    try:
        await reg.warm_up(60.0)
        started = time.monotonic()
        tools = await reg.list_tools_from_upstream(reg.policy.upstreams[0])
        assert [t["name"] for t in tools] == ["ping"] and time.monotonic() - started < 1.0
    finally:
        await reg.aclose()


def test_the_default_budget_is_ten_seconds_and_can_be_set_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    assert VeilgateSettings().upstream_warm_up_seconds == 10.0
    monkeypatch.setenv("VEILGATE_UPSTREAM_WARM_UP_SECONDS", "0")
    assert VeilgateSettings().upstream_warm_up_seconds == 0.0


def test_stdio_mode_warms_up_before_serving_and_http_mode_does_not(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    order: list[str] = []

    class FakeUpstreams:
        async def warm_up(self, budget: float) -> None:
            order.append(f"warm_up({budget:g})")

    class FakePipeline:
        upstreams = FakeUpstreams()

    class FakeServer:
        async def run_async(self, transport: str, **_: object) -> None:
            order.append(f"run_async({transport})")

    async def fake_pipeline(*_: object, **__: object) -> tuple[FakePipeline, None]:
        return FakePipeline(), None

    monkeypatch.setattr(cli_module, "create_gateway_pipeline", fake_pipeline)
    monkeypatch.setattr(cli_module, "create_gateway_server", lambda *_a, **_k: FakeServer())
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: '1'\nextends: recommended\n", encoding="utf-8")
    assert runner.invoke(app, ["run", "--config", str(policy)]).exit_code == 0
    assert order == ["warm_up(10)", "run_async(stdio)"]
    order.clear()
    assert runner.invoke(app, ["run", "--config", str(policy), "--transport", "http"]).exit_code == 0
    assert order == ["run_async(streamable-http)"]
