"""`/veilgate:setup`: puts a Claude Code project behind the plugin's gateway in one step, with no engine path to type.

Two modes, run from the project directory (the `/veilgate:setup` command runs them through `uv run`):
- `setup_project.py check` prepares the engine (`veilgate prepare`, from the wheel this plugin bundles; a no-op when it is already prepared) and then only REPORTS:
  which project servers would move behind Veilgate (`adopt --dry-run`), whether a hand-off is due (`handoff --dry-run`), and which servers stay outside.
  It writes nothing in the project.
- `setup_project.py apply` does the same preparation, then `adopt --client claude-code` (when the project's `.mcp.json` still has direct servers) and `handoff`
  (when the project has a `veilgate` entry). Both commands back up `.mcp.json` first and are undone with `veilgate handoff --restore` /
  `veilgate adopt --restore`, as their own output says.
Changing the user's files needs their consent, so the command runs `check`, shows the plan and asks before it runs `apply`.

The engine is found the way the guard checks it: a `prepared.json` in the plugin's data directory whose wheel is the one in this plugin's `dist/`.
The data directory is `CLAUDE_PLUGIN_DATA` when it is set, else every `<config>/plugins/data/veilgate-*` directory is tried. Standard library only.
Exit codes: 0 done (or nothing to do), 1 a step failed (its own output says why; nothing after it ran).
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import gateway_guard
from _state import GATEWAY_NAME, POLICY_FILE, project_dir, read_json, scan_project

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
EXIT_OK, EXIT_FAILED = 0, 1
RECONNECT = "Now run /mcp in Claude Code and reconnect 'plugin:veilgate:veilgate' (or start a new session) so the plugin's gateway starts on the new policy."


def say(message: str) -> None:
    print(message, flush=True)


def config_dir() -> Path:
    exported = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(exported) if exported else Path.home() / ".claude"


def bundled_wheel() -> Path | None:
    wheels = sorted((PLUGIN_ROOT / "dist").glob("veilgate-*.whl"))
    return wheels[-1] if len(wheels) == 1 else None


def data_dirs() -> list[Path]:
    """Where this plugin's prepared engine may be recorded: the exported data directory, else every Veilgate plugin data directory of the profile."""
    exported = os.environ.get("CLAUDE_PLUGIN_DATA")
    if exported:
        return [Path(exported)]
    root = config_dir() / "plugins" / "data"
    return sorted(p for p in root.glob(f"{GATEWAY_NAME}-*") if p.is_dir()) if root.is_dir() else []


def find_engine() -> tuple[str | None, str]:
    """The prepared engine for THIS plugin's wheel, or None and why not (the guard's own check, run against each candidate data directory)."""
    reasons = []
    saved = os.environ.get("CLAUDE_PLUGIN_DATA")
    try:
        for candidate in data_dirs():
            os.environ["CLAUDE_PLUGIN_DATA"] = str(candidate)
            launcher, why = gateway_guard.prepared_launcher()
            if launcher:
                return launcher[0], ""
            reasons.append(f"{candidate.name}: {why}")
    finally:
        if saved is None:
            os.environ.pop("CLAUDE_PLUGIN_DATA", None)
        else:
            os.environ["CLAUDE_PLUGIN_DATA"] = saved
    return None, "; ".join(reasons) or "no plugin data directory was found"


def run(label: str, argv: list[str], cwd: Path) -> bool:
    """Run one step with its output shown as it comes; True when it succeeded."""
    say(f"\n== {label}")
    try:  # VEILGATE_PLUGIN_SETUP: the engine then leaves out hints that tell the user to run the steps this script runs itself
        code = subprocess.call(argv, cwd=str(cwd), stdin=subprocess.DEVNULL, env={**os.environ, "VEILGATE_PLUGIN_SETUP": "1"})
    except OSError as e:
        say(f"FAILED | {label} | could not start '{argv[0]}': {e}")
        return False
    if code != 0:
        say(f"FAILED | {label} | exited with code {code}; the lines above say why. Nothing after this step ran.")
        return False
    return True


def prepare(project: Path) -> str | None:
    """Prepare the engine from the bundled wheel (quick when it already is), and return its executable."""
    uv = shutil.which("uv")
    if uv is None:
        say("FAILED | uv is not on PATH. Install uv (https://docs.astral.sh/uv/) and make it visible to Claude Code, then run /veilgate:setup again.")
        return None
    wheel = bundled_wheel()
    if wheel is None:
        say(f"FAILED | expected exactly one veilgate wheel in {PLUGIN_ROOT / 'dist'}; this plugin package is incomplete. Reinstall the plugin.")
        return None
    engine, _ = find_engine()
    if engine is None:  # `prepare` needs network access to the package index this once, and builds about 300 MB
        if not run("prepare the engine (first time: downloads the gateway's dependencies)", [uv, "tool", "run", "--from", str(wheel), "veilgate", "prepare"], project):
            return None
        engine, why = find_engine()
        if engine is None:
            say(f"FAILED | `veilgate prepare` finished but no prepared engine fits this plugin ({why}).")
            return None
    else:
        say(f"Engine already prepared: {engine}")
    return engine


def project_servers(project: Path) -> tuple[list[str], bool]:
    """The direct servers in the project's .mcp.json, and whether it has a `veilgate` entry."""
    data = read_json(project / ".mcp.json")
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    names = [n for n in servers if isinstance(n, str)] if isinstance(servers, dict) else []
    return [n for n in names if n.lower() != GATEWAY_NAME], any(n.lower() == GATEWAY_NAME for n in names)


def adopt_argv(engine: str, project: Path, dry_run: bool) -> list[str]:
    argv = [engine, "adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "--output", str(project / POLICY_FILE)]
    return [*argv, "--dry-run"] if dry_run else argv


def report_outside(project: Path) -> None:
    """Servers outside the project's .mcp.json (user or local scope) are not moved by adopt: say so."""
    outside = [s for s in scan_project(project).direct if "project's .mcp.json" not in s]
    if outside:
        say(f"\nWARNING UNPROTECTED | not moved by setup (they are not in the project's .mcp.json): {', '.join(outside)}. Move them into .mcp.json and run /veilgate:setup again, or remove them.")


def check(project: Path) -> int:
    engine = prepare(project)
    if engine is None:
        return EXIT_FAILED
    direct, has_entry = project_servers(project)
    policy = (project / POLICY_FILE).is_file()
    if direct:
        say(f"\nPLAN | adopt {len(direct)} server(s) from .mcp.json behind Veilgate: {', '.join(direct)}; then hand off to the plugin.")
        if not run("adopt (dry run, nothing is written)", adopt_argv(engine, project, dry_run=True), project):
            return EXIT_FAILED
    elif has_entry:
        say("\nPLAN | the project is adopted but not handed off: remove its 'veilgate' entry so the plugin is the only gateway.")
        if not run("handoff (dry run, nothing is written)", [engine, "handoff", "--dry-run"], project):
            return EXIT_FAILED
    elif policy:
        say(f"\nALREADY SET UP | {POLICY_FILE} exists, .mcp.json has no direct server and no 'veilgate' entry: the plugin serves this project.")
        report_outside(project)
        return EXIT_OK
    else:
        say("\nNOTHING TO SET UP | the project's .mcp.json has no MCP server to protect. Add servers to .mcp.json, then run /veilgate:setup again.")
        report_outside(project)
        return EXIT_OK
    report_outside(project)
    say("\nREADY | nothing in the project was changed. `setup_project.py apply` makes these changes (both back up .mcp.json first).")
    return EXIT_OK


def apply(project: Path) -> int:
    engine = prepare(project)
    if engine is None:
        return EXIT_FAILED
    direct, has_entry = project_servers(project)
    if direct:
        if not run("adopt", adopt_argv(engine, project, dry_run=False), project):
            return EXIT_FAILED
        direct, has_entry = project_servers(project)
    if has_entry:
        if not run("handoff", [engine, "handoff", "--mcp-json", str(project / ".mcp.json")], project):
            return EXIT_FAILED
    elif not (project / POLICY_FILE).is_file():
        say("\nNOTHING TO SET UP | the project's .mcp.json has no MCP server to protect.")
        return EXIT_OK
    report_outside(project)
    say(f"\nDONE | the plugin's gateway serves this project from {POLICY_FILE}. {RECONNECT}")
    return EXIT_OK


def main(argv: list[str]) -> int:
    mode = argv[0] if argv else "check"
    if mode not in ("check", "apply"):
        say("usage: setup_project.py [check|apply]")
        return EXIT_FAILED
    project, source = project_dir()
    say(f"Veilgate setup ({mode}) | project={project} (from {source}) | plugin version={gateway_guard.plugin_version()}")
    return check(project) if mode == "check" else apply(project)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
