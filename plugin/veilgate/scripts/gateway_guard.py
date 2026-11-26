"""Starts the Veilgate gateway for the Claude Code plugin, once, and only when that is safe.

Claude Code starts this script as the plugin's MCP server (the plugin's `.mcp.json` names it). It refuses, without starting a gateway, when:
- the project has no `policy.yaml`: a gateway with no policy has no upstreams, so it would show as connected while protecting nothing;
- another registration named `veilgate` exists for this project (its `.mcp.json`, or the user or local scope of Claude Code): two gateways
  would start every upstream twice and give the model two sets of tools;
- no launcher is named and the engine has not been prepared (`veilgate prepare`), or was prepared for another version of this plugin.
Otherwise it runs `<launcher> run --config <project>/policy.yaml` on this process's own stdin, stdout and stderr, so the protocol stream is never touched.
The launcher is the engine environment `veilgate prepare` built in the plugin's data directory (`engine/prepared.json` names it): that start needs no uv resolution
and no package index. A launcher named after `--` (the development build) is used as given. There is exactly one launch and no retry or fallback: the client's
connection is a live stream, and a second attempt could lose a request the first one had already read.
Before it starts, it logs every server that stays outside Veilgate (`WARNING UNPROTECTED`): starting the gateway does not move a server behind it, so a project
that was never handed off keeps its direct servers. Standard library only (see `_state.py` for the scopes read and what is not scanned). Each decision goes
to stderr and, when Claude Code provides a plugin data directory, to `guard.log` there.

Usage (from `.mcp.json`): gateway_guard.py [-- <launcher command> [launcher args...]]
Exit codes: 2 no policy, 3 duplicate registration, 5 the launcher could not be started, 6 engine not prepared; otherwise the gateway's own exit code. A launcher
that could not be started, or that exits non-zero, is logged as `FAILED` with the likely cause.
"""

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

from _state import GATEWAY_NAME, POLICY_FILE, plugin_version, project_dir, read_json, scan_project

EXIT_NO_POLICY, EXIT_DUPLICATE, EXIT_LAUNCHER, EXIT_NOT_PREPARED = 2, 3, 5, 6
PLUGIN_ROOT = Path(__file__).resolve().parent.parent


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


def main(argv: list[str]) -> int:
    named = argv[argv.index("--") + 1 :] if "--" in argv else argv  # the process that starts the guard may or may not pass the separator through
    project, source = project_dir()
    where = f"project={project} (from {source})"
    policy = project / POLICY_FILE
    found = scan_project(project)
    if found.note:
        log(f"WARNING | {found.note}")
    if not policy.is_file():
        log(f"REFUSED no-policy | {where} | there is no {POLICY_FILE} here; run `veilgate adopt --client claude-code` in the project first")
        return EXIT_NO_POLICY
    if found.registrations:
        log(f"REFUSED duplicate | {where} | a server named '{GATEWAY_NAME}' is already registered in {' and '.join(found.registrations)}; the plugin does not start a second gateway")
        return EXIT_DUPLICATE
    prepared = not named
    launcher = named
    if prepared:
        launcher, why = prepared_launcher()
        if not launcher:
            log(f"REFUSED not-prepared | {where} | {why}. Run /veilgate:setup in Claude Code (or `veilgate prepare`; it checks uv and needs network access once), then reconnect with /mcp")
            return EXIT_NOT_PREPARED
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
