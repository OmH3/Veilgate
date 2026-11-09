"""What the Veilgate plugin's scripts can see of a project: where a gateway is registered, and which servers run outside Veilgate. Read only.

Shared by `gateway_guard.py` (the MCP server command) and `status_notice.py` (the SessionStart hook). Standard library only, because both run apart from the
Veilgate environment. The scopes follow `veilgate.integrations.claude_code`: project scope = `.mcp.json`, user scope = the top-level `mcpServers` of
`.claude.json`, local scope = `projects[<project path>].mcpServers` of the same file, and `CLAUDE_CONFIG_DIR` moves that file.

Not scanned: managed servers, servers from other plugins, claude.ai connectors. An unreadable `.claude.json` is reported in `Scan.note`, never silently skipped.
"""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

GATEWAY_NAME = "veilgate"
POLICY_FILE = "policy.yaml"


@dataclass
class Scan:
    registrations: list[str] = field(default_factory=list)  # where a server named `veilgate` is defined
    direct: list[str] = field(default_factory=list)  # every other server, with its scope: it runs without Veilgate
    note: str | None = None  # why a scope could not be checked


def read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def server_names(servers: object) -> list[str]:
    return [name for name in servers if isinstance(name, str)] if isinstance(servers, dict) else []


def has_gateway(servers: object) -> bool:
    return any(name.lower() == GATEWAY_NAME for name in server_names(servers))


def same_path(stored: str, project: Path) -> bool:
    return os.path.normcase(os.path.normpath(stored)) == os.path.normcase(os.path.normpath(str(project)))


def plugin_version() -> str:
    """The version in this plugin's manifest, so the log shows which version served a session."""
    manifest = read_json(Path(__file__).resolve().parent.parent / ".claude-plugin" / "plugin.json")
    version = manifest.get("version") if isinstance(manifest, dict) else None
    return version if isinstance(version, str) else "unknown"


def project_dir() -> tuple[Path, str]:
    """The project and where that came from: `CLAUDE_PROJECT_DIR` (exported by Claude Code to plugin servers and hooks), else the working directory."""
    exported = os.environ.get("CLAUDE_PROJECT_DIR")
    return Path(exported or os.getcwd()), "CLAUDE_PROJECT_DIR" if exported else "the working directory"


def _add(scan: Scan, scope: str, servers: object) -> None:
    if has_gateway(servers):
        scan.registrations.append(f"the {scope}")
    scan.direct.extend(f"{name} ({scope})" for name in server_names(servers) if name.lower() != GATEWAY_NAME)


def scan_project(project: Path) -> Scan:
    scan = Scan()
    mcp = read_json(project / ".mcp.json")
    _add(scan, "project's .mcp.json", mcp.get("mcpServers") if isinstance(mcp, dict) else None)
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    state_path = (Path(config_dir) if config_dir else Path.home()) / ".claude.json"
    if not state_path.exists():
        return scan
    state = read_json(state_path)
    if not isinstance(state, dict):
        scan.note = f"could not read {state_path}; the user and local scopes were not checked"
        return scan
    _add(scan, "user scope of Claude Code", state.get("mcpServers"))
    projects = state.get("projects")
    if isinstance(projects, dict):
        resolved = project.resolve()
        for key, entry in projects.items():
            if isinstance(entry, dict) and same_path(key, resolved):
                _add(scan, "local scope of Claude Code", entry.get("mcpServers"))
    return scan
