"""Upstream MCP server registry and connection orchestrator."""

import asyncio
import json
import os
import queue
import shutil
import sys
import threading
import time
from collections.abc import Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastmcp import Client
from fastmcp.client.transports import (
    SSETransport,
    StdioTransport,
    StreamableHttpTransport,
)
from fastmcp.exceptions import ToolError
from pydantic import BaseModel

from veilgate.config.constants import ReasonCode
from veilgate.config.policy_models import Transport, UpstreamSpec, VeilgatePolicy
from veilgate.exceptions.types import (
    UpstreamError,
    UpstreamProtocolError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
)
from veilgate.upstream_secrets import SecretError, SecretStore, resolve_mapping
from veilgate.utils.logging_utils import setup_logger
from veilgate.utils.redact import sanitize_error_text

logger = setup_logger("veilgate.services.upstream_registry")

# Safe baseline OS environment variables forwarded to child stdio MCP servers (never includes VEILGATE_MASTER_KEY)
SAFE_OS_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "COMMONPROGRAMFILES",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "NODE_PATH",
    "NPM_CONFIG_CACHE",
)

INTERPRETER_COMMANDS_REQUIRING_ARGS: set[str] = {
    "python",
    "python3",
    "node",
    "npx",
    "uv",
    "uvx",
}


# JSON-RPC code the MCP SDK reports when the connection to a server closed (a crash or a refused start)
CONNECTION_CLOSED_CODE: int = -32000


class UpstreamHealth(BaseModel):
    """An upstream that is currently unavailable, as the gateway last saw it."""

    id: str
    reason: ReasonCode
    detail: str
    since: str


def short_reason(error: BaseException) -> str:
    """One line, at most 200 characters, secrets masked: the error's type and message, for logs, audit, status and the client.

    Upstream error text is free-form and can carry credentials (a rejected key, a url with a token), so nothing derived from it
    leaves the gateway unsanitized. Tracebacks are not logged for upstream failures for the same reason (they repeat the raw text).
    """
    return sanitize_error_text(f"{type(error).__name__}: {error}")


def is_application_error(error: BaseException) -> bool:
    """True when the server answered with an error of its own (a tool failed, an unknown tool), not when it is unreachable."""
    if isinstance(error, ToolError):
        return True
    code = getattr(error, "code", None)  # JSON-RPC errors carry their code
    return isinstance(code, int) and code != CONNECTION_CLOSED_CODE


def classify_failure(server_id: str, error: BaseException) -> UpstreamError:
    """Map an exception from talking to an upstream to the error the client should see.

    A server that answered with an error stays an UPSTREAM_ERROR; anything else (cannot start, cannot connect, connection
    closed) means the server is unavailable.
    """
    if is_application_error(error):
        return UpstreamProtocolError(server_id=server_id, safe_message=f"Upstream call error: {short_reason(error)}")
    return UpstreamUnavailableError(server_id, f"Upstream server '{server_id}' is unavailable: {short_reason(error)}")


STDERR_BATCH_IDLE_SECONDS: float = 0.2
STDERR_BATCH_MAX_CHARS: int = 4000
STDERR_OPT_IN_LABEL = "UPSTREAM_STDERR [OPT-IN, MAY CONTAIN SENSITIVE DATA, masking is best-effort]"


class StderrRelay:
    """Receives a stdio upstream's stderr through a pipe so it never reaches the gateway's own stderr raw (an upstream can print
    credentials there: a rejected key, a connection string).

    By default the content is **suppressed**: the pipe is drained (a full pipe would block the child) and only generic metadata is
    logged per burst of output (line and byte counts). With `log_content` (the opt-in setting `VEILGATE_LOG_UPSTREAM_STDERR`) the text
    is logged after best-effort masking, under a label that says it may be sensitive. Masking is a heuristic, not a guarantee; in
    particular a secret split across two bursts is not recognised.

    Lines that arrive together are joined before masking, because a child's logger often wraps a long line in the middle of a token
    (indenting the continuation). Continuation lines are rejoined without their indentation; the padding a logger puts after a soft
    wrap keeps the words apart.
    """

    def __init__(self, server_id: str, log_content: bool = False) -> None:
        self._log_content = log_content
        self._announced = False
        read_fd, write_fd = os.pipe()
        self.writer = os.fdopen(write_fd, "w", encoding="utf-8", errors="replace")
        self._reader = os.fdopen(read_fd, "r", encoding="utf-8", errors="replace")
        self._lines: queue.Queue[str | None] = queue.Queue()
        threading.Thread(target=self._read, name=f"stderr-read-{server_id}", daemon=True).start()
        threading.Thread(target=self._emit, args=(server_id,), name=f"stderr-log-{server_id}", daemon=True).start()

    def _read(self) -> None:
        for line in self._reader:
            self._lines.put(line)
        self._lines.put(None)

    def _emit(self, server_id: str) -> None:
        batch: list[str] = []
        raw_bytes = 0
        while True:
            try:
                line = self._lines.get(timeout=STDERR_BATCH_IDLE_SECONDS)
            except queue.Empty:
                self._flush(server_id, batch, raw_bytes)
                raw_bytes = 0
                continue
            if line is None:
                self._flush(server_id, batch, raw_bytes)
                return
            raw_bytes += len(line.encode("utf-8", errors="replace"))
            batch.append(line.rstrip("\r\n").lstrip())  # a continuation line loses its indentation; trailing padding keeps word breaks
            if sum(len(part) for part in batch) > STDERR_BATCH_MAX_CHARS:
                self._flush(server_id, batch, raw_bytes)
                raw_bytes = 0

    def _flush(self, server_id: str, batch: list[str], raw_bytes: int) -> None:
        lines = len(batch)
        text = "".join(batch)
        batch.clear()
        if not lines:
            return
        if self._log_content:
            if text.strip():
                logger.info(f"{STDERR_OPT_IN_LABEL} | server={server_id} | {sanitize_error_text(text, 2000)}")
            return
        hint = ""
        if not self._announced:
            self._announced = True
            hint = " | content is not logged; VEILGATE_LOG_UPSTREAM_STDERR=true logs it (potentially sensitive)"
        logger.info(f"UPSTREAM_STDERR | server={server_id} | output suppressed: lines={lines} bytes={raw_bytes}{hint}")

    def close(self) -> None:
        self.writer.close()


class UpstreamRegistry:
    """Manages spawning, lifecycle, and invocation of configured upstream MCP servers."""

    def __init__(
        self,
        policy: VeilgatePolicy,
        default_timeout_seconds: float = 30.0,
        log_upstream_stderr: bool = False,
        secret_store: SecretStore | None = None,
    ) -> None:
        self.policy: VeilgatePolicy = policy
        self.default_timeout_seconds: float = default_timeout_seconds
        # In-memory FastMCP server handles for test fixtures
        self._test_servers: dict[str, Any] = {}
        self._connections: dict[str, tuple[str, StdioTransport]] = {}
        self._connection_locks: dict[str, asyncio.Lock] = {}
        # Upstreams that are down right now, by id; kept in memory only (a restart re-discovers them on the first listing)
        self.health: dict[str, UpstreamHealth] = {}
        self._stderr_relays: dict[str, StderrRelay] = {}
        self.log_upstream_stderr: bool = log_upstream_stderr
        self.secret_store: SecretStore = secret_store or SecretStore()
        if log_upstream_stderr:
            logger.warning(
                "UPSTREAM_STDERR_LOGGING_ENABLED | OPT-IN (VEILGATE_LOG_UPSTREAM_STDERR): upstream stderr is written to this log; "
                "it can contain credentials and the masking is best-effort, not a guarantee"
            )

    @asynccontextmanager
    async def _client(self, server_id: str, target: Any, spec: UpstreamSpec | None):
        """Reuse local stdio sessions; serialize use and never replay failed calls.

        Remote and in-process transports retain their existing lifetime. A local
        session is owned by this registry, not shared between gateway instances.
        """
        if not isinstance(target, StdioTransport) or spec is None:
            async with Client(target) as client:
                yield client
            return
        lock = self._connection_locks.setdefault(server_id, asyncio.Lock())
        async with lock:
            signature = spec.model_dump_json() + json.dumps(self._build_safe_env(spec), sort_keys=True)
            cached = self._connections.get(server_id)
            if cached is not None and cached[0] != signature:
                del self._connections[server_id]
                await cached[1].disconnect()
                cached = None
            transport = cached[1] if cached else target
            self._connections[server_id] = (signature, transport)
            try:
                async with Client(transport) as client:
                    yield client
            except BaseException:
                # Cancellation/timeouts may leave the outcome unknown. Discard
                # the session; a subsequent request may reconnect, never retry.
                self._connections.pop(server_id, None)
                await transport.disconnect()
                raise

    def _stderr_relay(self, server_id: str) -> StderrRelay:
        """One relay per upstream, shared by every process the registry starts for it."""
        if server_id not in self._stderr_relays:
            self._stderr_relays[server_id] = StderrRelay(server_id, self.log_upstream_stderr)
        return self._stderr_relays[server_id]

    def mark_down(self, server_id: str, error: UpstreamError) -> bool:
        """Record `server_id` as unavailable. True when this is a new outage (it was up, or failed for another reason)."""
        known = self.health.get(server_id)
        new = known is None or known.reason != error.reason
        self.health[server_id] = UpstreamHealth(
            id=server_id,
            reason=error.reason,
            detail=error.safe_message[:300],
            since=known.since if known is not None and not new else datetime.now(UTC).isoformat(timespec="seconds"),
        )
        return new

    def mark_up(self, server_id: str) -> bool:
        """Record `server_id` as available. True when it was down (a recovery)."""
        return self.health.pop(server_id, None) is not None

    def unavailable(self) -> list[UpstreamHealth]:
        return list(self.health.values())

    async def aclose(self) -> None:
        """Release owned subprocesses at gateway shutdown."""
        for server_id in list(self._connections):
            async with self._connection_locks[server_id]:
                cached = self._connections.pop(server_id, None)
                if cached is not None:
                    await cached[1].disconnect()
        # after the processes are gone, so none of them writes to a closed pipe
        for relay in self._stderr_relays.values():
            relay.close()
        self._stderr_relays.clear()

    def register_test_server(self, server_id: str, server: Any) -> None:
        """Register an active FastMCP test server for in-process fixtures."""
        self._test_servers[server_id] = server

    def _build_safe_env(self, upstream_spec: UpstreamSpec) -> dict[str, str]:
        """Construct sanitized environment dictionary for child stdio subprocesses."""
        safe_env: dict[str, str] = {
            k: os.environ[k] for k in SAFE_OS_ENV_KEYS if k in os.environ
        }
        if upstream_spec.env:
            for k, v in self._resolve(upstream_spec, upstream_spec.env, "start", "env").items():
                if k != "VEILGATE_MASTER_KEY":
                    safe_env[k] = v
        safe_env.pop("VEILGATE_MASTER_KEY", None)
        return safe_env

    def _resolve(self, upstream_spec: UpstreamSpec, values: dict[str, str], action: str, what: str) -> dict[str, str]:
        """Resolve secret references (keyring, then environment). Fails closed: if any cannot be resolved the upstream is not started.

        The error names the references and never a value; W4 reports the upstream as unavailable.
        """
        try:
            return resolve_mapping(values, self.secret_store)
        except SecretError as e:
            raise UpstreamUnavailableError(upstream_spec.id, f"Upstream server '{upstream_spec.id}' cannot {action}: unresolved secret in its {what} ({e})") from e

    def _build_client_target(self, upstream_spec: UpstreamSpec) -> Any | None:
        """Resolve FastMCP Client transport or in-memory server handle for an upstream spec."""
        if upstream_spec.id in self._test_servers:
            return self._test_servers[upstream_spec.id]

        if upstream_spec.transport == Transport.STDIO:
            cmd = (upstream_spec.command or "").strip()
            if not cmd:
                return None
            # Do not launch bare interactive REPLs when headless placeholder specs omit script args
            if cmd.lower() in INTERPRETER_COMMANDS_REQUIRING_ARGS and not upstream_spec.args:
                return None

            if cmd.lower() in ("python", "python3"):
                resolved_cmd = sys.executable
            else:
                resolved_cmd = shutil.which(cmd) or cmd

            return StdioTransport(
                command=resolved_cmd,
                args=list(upstream_spec.args),
                env=self._build_safe_env(upstream_spec),
                log_file=self._stderr_relay(upstream_spec.id).writer,
            )

        if upstream_spec.transport == Transport.HTTP and upstream_spec.url:
            return StreamableHttpTransport(upstream_spec.url, headers=self._resolve(upstream_spec, upstream_spec.headers, "connect", "headers") or None)

        if upstream_spec.transport == Transport.SSE and upstream_spec.url:
            return SSETransport(upstream_spec.url, headers=self._resolve(upstream_spec, upstream_spec.headers, "connect", "headers") or None)

        return None

    async def list_tools_from_upstream(
        self, upstream_spec: UpstreamSpec
    ) -> list[dict[str, Any]]:
        """Introspect tools from upstream server over configured transport.

        Raises UpstreamUnavailableError (no usable command or url, cannot start or connect, connection closed),
        UpstreamTimeoutError, or UpstreamProtocolError (the server answered with an error). It never returns an empty
        list for a server it could not reach.
        """
        target = self._build_client_target(upstream_spec)
        if target is None:
            raise UpstreamUnavailableError(
                upstream_spec.id, f"Upstream server '{upstream_spec.id}' has no usable command or url."
            )

        timeout_s = upstream_spec.timeout_seconds or self.default_timeout_seconds
        try:
            async with asyncio.timeout(timeout_s):
                async with self._client(upstream_spec.id, target, upstream_spec) as client:
                    tools = await client.list_tools()
                    return [
                        {
                            "name": t.name,
                            "description": t.description or "",
                            "inputSchema": t.input_schema if hasattr(t, "input_schema") else getattr(t, "inputSchema", {}),
                            "outputSchema": t.output_schema if hasattr(t, "output_schema") else getattr(t, "outputSchema", None),
                        }
                        for t in tools
                    ]
        except TimeoutError as e:
            logger.error(f"ERROR | {short_reason(e)}")
            raise UpstreamTimeoutError(server_id=upstream_spec.id, timeout_seconds=timeout_s) from e
        except UpstreamError:
            raise
        except Exception as e:
            logger.error(f"ERROR | {short_reason(e)}")
            raise classify_failure(upstream_spec.id, e) from e

    async def warm_up(self, budget_seconds: float) -> None:
        """Start the stdio upstreams and read each tool list once, for at most `budget_seconds`, before the client's first request.

        Only a head start: the first `tools/list` spawns every stdio upstream, which can take longer than a client allows for that request, while the gateway's
        start-up is allowed much longer. Each upstream is read exactly as `tools/list` reads it, so the running session is the one that request then reuses.
        Nothing is recorded here: results and failures are dropped, and `tools/list` probes again and records what it finds. An upstream that does not answer
        in time is cancelled (its session is discarded) and is probed by `tools/list` as before. Remote upstreams are not touched.
        """
        specs = [u for u in self.policy.upstreams if u.transport == Transport.STDIO]
        if budget_seconds <= 0 or not specs:
            return
        started = time.monotonic()
        logger.info(f"STARTED | step=warm_up | upstreams={','.join(u.id for u in specs)} | budget_seconds={budget_seconds:g}")
        try:
            async with asyncio.timeout(budget_seconds):
                # return_exceptions: whatever an upstream raises here (a failure, a missing secret) is raised again, and handled, by the tools/list probe
                outcomes = await asyncio.gather(*(self.list_tools_from_upstream(u) for u in specs), return_exceptions=True)
        except TimeoutError:
            logger.warning(f"WARM_UP_TIMEOUT | not every upstream answered within {budget_seconds:g} s; tools/list probes the rest")
            return
        ready = sum(not isinstance(outcome, BaseException) for outcome in outcomes)
        logger.info(f"SUCCESS | step=warm_up | ready={ready}/{len(specs)} | seconds={time.monotonic() - started:.1f}")

    async def call_upstream_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Forward a tool call to the specified upstream server with timeout handling."""
        timeout_s = self.default_timeout_seconds
        upstream_spec = next((u for u in self.policy.upstreams if u.id == server_id), None)
        if upstream_spec and upstream_spec.timeout_seconds:
            timeout_s = upstream_spec.timeout_seconds

        target: Any | None = None
        if server_id in self._test_servers:
            target = self._test_servers[server_id]
        elif upstream_spec is not None:
            target = self._build_client_target(upstream_spec)

        if target is None:
            raise UpstreamUnavailableError(server_id=server_id)

        logger.info(f"STARTED | step=call_upstream_tool | server={server_id} | tool={tool_name}")
        logger.info(
            f"INPUT | step=call_upstream_tool | {json.dumps({'server': server_id, 'tool': tool_name, 'keys': list(arguments.keys())}, ensure_ascii=False)}"
        )
        try:
            async with asyncio.timeout(timeout_s):
                async with self._client(server_id, target, upstream_spec) as client:
                    result = await client.call_tool(tool_name, arguments=dict(arguments))
                    content_list: list[dict[str, Any]] = []
                    for c in result.content:
                        if hasattr(c, "text"):
                            content_list.append({"type": "text", "text": c.text})

                    structured = getattr(result, "structured_content", None)
                    # If upstream returned a JSON string in TextContent without structured_content, parse it
                    if structured is None and len(content_list) == 1:
                        raw_text = content_list[0].get("text", "").strip()
                        if (raw_text.startswith("{") and raw_text.endswith("}")) or (
                            raw_text.startswith("[") and raw_text.endswith("]")
                        ):
                            try:
                                parsed = json.loads(raw_text)
                                if isinstance(parsed, (dict, list)):
                                    structured = parsed
                            except json.JSONDecodeError:
                                pass

                    output_data = {
                        "content": content_list,
                        "structured_content": structured,
                        "is_error": result.is_error,
                    }
        except TimeoutError as e:
            logger.error(f"ERROR | {short_reason(e)}")
            raise UpstreamTimeoutError(server_id=server_id, timeout_seconds=timeout_s) from e
        except UpstreamError:
            raise
        except Exception as e:
            logger.error(f"ERROR | {short_reason(e)}")
            raise classify_failure(server_id, e) from e

        logger.info(
            f"OUTPUT | step=call_upstream_tool | {json.dumps({'server': server_id, 'tool': tool_name, 'is_error': output_data['is_error'], 'has_structured': output_data['structured_content'] is not None}, ensure_ascii=False)}"
        )
        logger.info(f"SUCCESS | step=call_upstream_tool | server={server_id} | tool={tool_name}")
        return output_data
