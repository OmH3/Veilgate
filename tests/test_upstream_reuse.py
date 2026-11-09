"""Exercise connection lifetime with an actual isolated stdio subprocess."""

import asyncio
import sys

import pytest

from veilgate.config.policy_models import UpstreamSpec, VeilgatePolicy
from veilgate.exceptions.types import UpstreamProtocolError, UpstreamTimeoutError
from veilgate.services.upstream_registry import UpstreamRegistry


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def registry(tmp_path):
    script = tmp_path / "upstream.py"
    script.write_text('''
import asyncio, os
from pathlib import Path
from fastmcp import FastMCP
server = FastMCP("lifetime-fixture")
@server.tool
async def probe(delay: float = 0, fail: bool = False) -> dict:
    with Path(__file__).with_suffix(".calls").open("a") as f:
        f.write("call\\n")
    await asyncio.sleep(delay)
    if fail:
        raise ValueError("fixture failure")
    return {"pid": os.getpid()}
server.run(show_banner=False)
''', encoding="utf-8")
    spec = UpstreamSpec(id="fixture", command=sys.executable, args=[str(script)])
    return UpstreamRegistry(VeilgatePolicy(upstreams=[spec])), script


@pytest.mark.anyio
async def test_stdio_reuse_config_change_and_cleanup(registry):
    upstreams, _ = registry
    spec = upstreams.policy.upstreams[0]
    try:
        await upstreams.list_tools_from_upstream(spec)
        transport = upstreams._connections[spec.id][1]
        first = await upstreams.call_upstream_tool(spec.id, "probe", {})
        second = await upstreams.call_upstream_tool(spec.id, "probe", {})
        assert first["structured_content"]["pid"] == second["structured_content"]["pid"]
        assert upstreams._connections[spec.id][1] is transport
        spec.env = {"VEILGATE_TEST_REVISION": "2"}
        await upstreams.call_upstream_tool(spec.id, "probe", {})
        assert upstreams._connections[spec.id][1] is not transport
        assert transport._connect_task is None
        replacement = upstreams._connections[spec.id][1]
    finally:
        await upstreams.aclose()
    assert replacement._connect_task is None
    assert not upstreams._connections


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["error", "timeout", "cancel"])
async def test_failed_calls_discard_session_without_replay(registry, mode):
    upstreams, script = registry
    spec = upstreams.policy.upstreams[0]
    try:
        await upstreams.list_tools_from_upstream(spec)
        transport = upstreams._connections[spec.id][1]
        if mode == "error":
            with pytest.raises(UpstreamProtocolError):
                await upstreams.call_upstream_tool(spec.id, "probe", {"fail": True})
        elif mode == "timeout":
            # The connection is already warm. Tighten the registry default, not the spec: the spec is part of the
            # connection signature, so changing spec.timeout_seconds reconnects and puts a subprocess start inside the
            # 5 s budget (T4: that failed whenever the start took about 5 s).
            upstreams.default_timeout_seconds = 5
            with pytest.raises(UpstreamTimeoutError):
                await upstreams.call_upstream_tool(spec.id, "probe", {"delay": 30})
        else:
            task = asyncio.create_task(upstreams.call_upstream_tool(spec.id, "probe", {"delay": 30}))
            for _ in range(100):
                if script.with_suffix(".calls").exists():
                    break
                await asyncio.sleep(.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert script.with_suffix(".calls").read_text().splitlines() == ["call"]
        assert not upstreams._connections
        assert transport._connect_task is None
        upstreams.default_timeout_seconds = 30.0  # the recovery call starts a new subprocess
        await upstreams.call_upstream_tool(spec.id, "probe", {})
        assert script.with_suffix(".calls").read_text().splitlines() == ["call", "call"]
    finally:
        await upstreams.aclose()
