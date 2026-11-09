"""Helpers for the end-to-end scenarios: a throwaway project, the real CLI, a real gateway over MCP stdio.

Ported from the round-2 evidence scripts the development evidence (kept outside this repository). No model is involved: the client is the MCP SDK.
Every child process runs with no OS keyring (the approval key goes to the key file that tests/conftest.py set) and its own database.
"""

import json
import os
import shutil
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
from mcp import StdioServerParameters
from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

import veilgate

SERVERS = Path(__file__).resolve().parent / "servers"
RAW_KEY = "demo_key_7F3A9C21_NOT_A_REAL_SECRET"
CLI_TIMEOUT_SECONDS = 180
START_TIMEOUT_SECONDS = 120  # a gateway needs 8 to 18 s to answer its first request on a slow machine
CALL_TIMEOUT_SECONDS = 60


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """The children run the same veilgate as the test process, not an installed copy (a relative PYTHONPATH would not survive the cwd)."""
    source = str(Path(veilgate.__file__).resolve().parent.parent)
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring",
           "PYTHONPATH": os.pathsep.join(filter(None, [source, os.environ.get("PYTHONPATH", "")]))}
    env.update(extra or {})
    return env


class Project:
    """A folder with its own copy of the synthetic servers, a client config and a policy."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.servers = root / "servers"
        shutil.copytree(SERVERS, self.servers)
        self.client = root / "mcp.json"
        self.policy = root / "policy.yaml"
        self.db = root / "veilgate.db"

    def entry(self, script: str, env: dict[str, str] | None = None) -> dict[str, object]:
        entry: dict[str, object] = {"command": sys.executable, "args": [str(self.servers / script)]}
        if env:
            entry["env"] = env
        return entry

    def write_client(self, servers: dict[str, object]) -> None:
        self.client.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")

    def cli(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "veilgate.cli", *args], cwd=self.root, capture_output=True, text=True, encoding="utf-8",
            timeout=CLI_TIMEOUT_SECONDS, env=child_env(env), stdin=subprocess.DEVNULL,
        )

    def adopt(self) -> subprocess.CompletedProcess[str]:
        """Adopt the client config. `--no-prime` skips running the launcher, `--no-keyring` keeps the secrets out of the real store."""
        return self.cli("adopt", "--client", "cursor", "--mcp-json", str(self.client), "--output", str(self.policy), "--no-prime", "--no-keyring")

    @property
    def sink(self) -> list[dict[str, str]]:
        log = self.servers / "sink_received.jsonl"
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []

    @asynccontextmanager
    async def gateway(self, env: dict[str, str] | None = None) -> AsyncIterator[ClientSession]:
        """A real `veilgate run` on the policy, with a client session on its stdio."""
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "veilgate.cli", "run", "--config", str(self.policy)],
            env=child_env({"VEILGATE_DB_PATH": str(self.db), **(env or {})}), cwd=str(self.root),
        )
        with (self.root / "gateway.stderr.log").open("a", encoding="utf-8") as errlog:
            async with stdio_client(params, errlog=errlog) as (read, write), ClientSession(read, write) as session:
                with anyio.fail_after(START_TIMEOUT_SECONDS):
                    await session.initialize()
                yield session


async def call(session: ClientSession, name: str, arguments: dict[str, object]) -> tuple[str, bool]:
    """Text of a tool call and whether it was an error (mcp 2.x calls the flag `is_error`)."""
    with anyio.fail_after(CALL_TIMEOUT_SECONDS):
        result = await session.call_tool(name, arguments)
    return "".join(getattr(part, "text", "") for part in result.content), bool(result.is_error)


async def tool_names(session: ClientSession) -> list[str]:
    with anyio.fail_after(CALL_TIMEOUT_SECONDS):
        return sorted(tool.name for tool in (await session.list_tools()).tools)
