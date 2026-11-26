"""Starts the Veilgate gateway for the Claude Code plugin, once, and only when that is safe.

Claude Code starts this script as the plugin's MCP server (the plugin's `.mcp.json` names it). It does not start a gateway when:
- the project has no `policy.yaml`: a gateway with no policy has no upstreams, so it would show as connected while protecting nothing;
- another registration named `veilgate` exists for this project (its `.mcp.json`, or the user or local scope of Claude Code): two gateways
  would start every upstream twice and give the model two sets of tools;
- no launcher is named and the engine has not been prepared (`veilgate prepare`), or was prepared for another version of this plugin.
For no policy and an unprepared engine it then serves a minimal MCP server itself (#15) instead of exiting, so Claude Code does not show "failed" in every project
the plugin is not set up for: one tool, `veilgate_status`, whose description and result say that nothing is protected and to run /veilgate:setup. It proxies
nothing. A duplicate registration still exits: the other gateway serves the project.
Otherwise it runs `<launcher> run --config <project>/policy.yaml` on this process's own stdin, stdout and stderr, so the protocol stream is never touched.
The launcher is the engine environment `veilgate prepare` built in the plugin's data directory (`engine/prepared.json` names it): that start needs no uv resolution
and no package index. A launcher named after `--` (the development build) is used as given. There is exactly one launch and no retry or fallback: the client's
connection is a live stream, and a second attempt could lose a request the first one had already read.
Before it starts, it logs every server that stays outside Veilgate (`WARNING UNPROTECTED`): starting the gateway does not move a server behind it, so a project
that was never handed off keeps its direct servers. Standard library only (see `_state.py` for the scopes read and what is not scanned). Each decision goes
to stderr and, when Claude Code provides a plugin data directory, to `guard.log` there.

Usage (from `.mcp.json`): gateway_guard.py [-- <launcher command> [launcher args...]]
Exit codes: 2 no policy and 6 engine not prepared (once the client closes the setup notice's stream), 3 duplicate registration, 5 the launcher could not be started; otherwise the gateway's own exit code. A launcher
that could not be started, or that exits non-zero, is logged as `FAILED` with the likely cause.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import BinaryIO

from _state import GATEWAY_NAME, POLICY_FILE, plugin_version, project_dir, read_json, scan_project

EXIT_NO_POLICY, EXIT_DUPLICATE, EXIT_LAUNCHER, EXIT_NOT_PREPARED = 2, 3, 5, 6
PLUGIN_ROOT = Path(__file__).resolve().parent.parent
STATUS_TOOL = "veilgate_status"
DEFAULT_PROTOCOL = "2025-06-18"


def log(message: str) -> None:
    print(f"veilgate plugin: {message}", file=sys.stderr, flush=True)
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data_dir:
        return
    try:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        with open(Path(data_dir) / "guard.log", "a", encoding="utf-8") as handle:
            print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} pid={os.getpid()} {message}", file=handle)
    except OSError:
        pass  # the file log is a convenience: failing to write it must not change the decision


def prepared_launcher() -> tuple[list[str], str]:
    """The prepared engine's command, or an empty list and why there is none. A cheap check: the record, the bundled wheel's hash and the executable's presence."""
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data_dir:
        return [], "Claude Code did not give the plugin a data directory"
    engine = Path(data_dir) / "engine"
    record = read_json(engine / "prepared.json")
    if not isinstance(record, dict):
        return [], "the engine has not been prepared (there is no engine/prepared.json in the plugin's data directory)"
    wheel = PLUGIN_ROOT / "dist" / str(record.get("wheel", ""))
    if not wheel.is_file():
        return [], f"the wheel the engine was prepared from ({record.get('wheel')}) is not in this plugin any more"
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != record.get("wheel_sha256"):
        return [], "the engine was prepared for another version of this plugin (the plugin was updated)"
    executable = Path(str(record.get("executable", "")))
    if not executable.is_file():
        return [], "the prepared engine's executable is missing"
    try:
        executable.resolve().relative_to(engine.resolve())
    except ValueError:
        return [], "the prepared engine is outside the plugin's data directory"
    return [str(executable)], ""


def notice_reply(message: dict[str, object], status: str) -> dict[str, object] | None:
    """The answer to one JSON-RPC message from the client, or None for a notification. Only what a client needs to list and call the one status tool."""
    method, ident = message.get("method"), message.get("id")
    if ident is None:
        return None
    if method == "initialize":
        params = message.get("params")
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        result: dict[str, object] = {
            "protocolVersion": requested if isinstance(requested, str) else DEFAULT_PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": GATEWAY_NAME, "version": plugin_version()},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        tool = {
            "name": STATUS_TOOL,
            "description": f"Veilgate is NOT protecting this project's MCP servers: {status} Call this tool to get the setup steps for the user.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": True},
        }
        result = {"tools": [tool]}
    elif method == "tools/call":
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if name != STATUS_TOOL:
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        text = (
            f"Veilgate is not protecting this project: {status}\n"
            "To protect it, run /veilgate:setup in this project, then /mcp to reconnect plugin:veilgate:veilgate. "
            "If this project should not use Veilgate, nothing needs doing."
        )
        result = {"content": [{"type": "text", "text": text}], "isError": False}
    elif method in ("resources/list", "prompts/list"):
        result = {method.split("/")[0]: []}
    else:
        return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def serve_notice(status: str, stdin: BinaryIO, stdout: BinaryIO) -> None:
    """Answer the client over newline-delimited JSON-RPC on stdio until it closes the stream. Standard library only; nothing is proxied."""
    while True:
        try:
            line = stdin.readline()
        except (OSError, ValueError):
            return
        if not line:
            return
        try:
            message = json.loads(line)
        except ValueError:
            reply: dict[str, object] | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            reply = notice_reply(message, status) if isinstance(message, dict) else None
        if reply is not None:
            stdout.write(json.dumps(reply).encode("utf-8") + b"\n")
            stdout.flush()


def refuse_with_notice(code: int, status: str) -> int:
    """Serve the setup notice on this process's stdio, then return the refusal's exit code."""
    serve_notice(status, sys.stdin.buffer, sys.stdout.buffer)
    return code


def main(argv: list[str]) -> int:
    named = argv[argv.index("--") + 1 :] if "--" in argv else argv  # the process that starts the guard may or may not pass the separator through
    project, source = project_dir()
    where = f"project={project} (from {source})"
    policy = project / POLICY_FILE
    found = scan_project(project)
    if found.note:
        log(f"WARNING | {found.note}")
    if not policy.is_file():
        log(f"REFUSED no-policy | {where} | there is no {POLICY_FILE} here; run /veilgate:setup in Claude Code in this project. Serving the setup notice instead")
        return refuse_with_notice(EXIT_NO_POLICY, f"there is no {POLICY_FILE} in {project}.")
    if found.registrations:
        log(f"REFUSED duplicate | {where} | a server named '{GATEWAY_NAME}' is already registered in {' and '.join(found.registrations)}; the plugin does not start a second gateway")
        return EXIT_DUPLICATE
    prepared = not named
    launcher = named
    if prepared:
        launcher, why = prepared_launcher()
        if not launcher:
            log(f"REFUSED not-prepared | {where} | {why}. Run /veilgate:setup in Claude Code (or `veilgate prepare`; it checks uv and needs network access once), then reconnect with /mcp. Serving the setup notice instead")
            return refuse_with_notice(EXIT_NOT_PREPARED, f"{why}.")
    if found.direct:
        log(
            f"WARNING UNPROTECTED | {where} | {len(found.direct)} server(s) stay outside Veilgate and reachable without it: {', '.join(found.direct)}. "
            "Starting the gateway does not move them behind it; `veilgate handoff --dry-run` in the project shows which are also in the policy"
        )
    log(f"START | version={plugin_version()} | {where} | policy={policy} | launcher={launcher[0]} | {'prepared engine' if prepared else 'named launcher'}")
    started = time.time()
    try:
        code = subprocess.call([*launcher, "run", "--config", str(policy)])  # one launch, no retry
    except OSError as e:
        advice = "run `veilgate prepare --force`" if prepared else "the plugin needs uv and uvx on PATH; install uv (https://docs.astral.sh/uv/) and restart Claude Code"
        log(f"FAILED launcher-not-started | {where} | could not start '{launcher[0]}' ({e}). {advice}")
        return EXIT_LAUNCHER
    if code != 0:
        hint = (
            "its own output above says why; if it never answered, run `veilgate prepare --force`. No retry is made: the client's connection is a live stream"
            if prepared
            else "if the gateway never answered, uv may not have been able to fetch its dependencies (offline, or the package index unreachable); the lines above, written by uv, say why"
        )
        log(f"FAILED launcher-exited | {where} | '{launcher[0]}' exited with code {code} after {time.time() - started:.0f} s. {hint}")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
