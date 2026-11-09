"""Claude Code scopes (W9): where its MCP servers live, and which of them would stay outside Veilgate.

Checked against Claude Code 2.1.316 on Windows with an isolated profile the development evidence (kept outside this repository):
- project scope: `.mcp.json` in the project, `{"mcpServers": {...}}`. `adopt` rewires this file, and only this one.
- user scope: the top-level `mcpServers` of `~/.claude.json`.
- local scope: `projects["<project path, forward slashes>"].mcpServers` of the same file.
- `CLAUDE_CONFIG_DIR` moves that file to `$CLAUDE_CONFIG_DIR/.claude.json`.
- Precedence when one name is defined twice, from the documentation (not tested here): local, then project, then user.

This module only reads. It never writes a user-level or local-scope file: a server found there is reported, not migrated.
Not covered: managed servers (`managed-mcp.json`, `managedMcpServers`; their paths are not verified), servers a plugin provides and claude.ai connectors.
"""

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from veilgate.adopt import GATEWAY_NAME

CLAUDE_STATE_FILE = ".claude.json"
CONFIG_DIR_ENV = "CLAUDE_CONFIG_DIR"


class ScopeServer(BaseModel):
    """One server defined in a scope that `adopt` does not edit."""

    name: str
    scope: Literal["user", "local"]


class ScopeReport(BaseModel):
    """The servers Claude Code would still start without Veilgate, from the scopes `adopt` leaves alone."""

    state_path: Path
    direct: list[ScopeServer] = Field(default_factory=list, description="Servers other than the gateway entry; reachable without Veilgate.")
    gateway_entries: list[ScopeServer] = Field(default_factory=list, description="Entries named like the gateway; a local one overrides the project entry.")
    warning: str | None = Field(default=None, description="Why the scopes could not be checked; never silent.")


def claude_state_path(environ: Mapping[str, str] | None = None) -> Path:
    """Claude Code's user-level state file: `$CLAUDE_CONFIG_DIR/.claude.json` when that is set, else `~/.claude.json`."""
    env = os.environ if environ is None else environ
    config_dir = env.get(CONFIG_DIR_ENV)
    return (Path(config_dir) if config_dir else Path.home()) / CLAUDE_STATE_FILE


def _same_path(stored: str, project_dir: Path) -> bool:
    return os.path.normcase(os.path.normpath(stored)) == os.path.normcase(os.path.normpath(str(project_dir)))


def _names(servers: object) -> list[str]:
    return [name for name in servers if isinstance(name, str)] if isinstance(servers, dict) else []


def other_scope_servers(project_dir: Path, state_path: Path) -> ScopeReport:
    """List the user-scope and the project's local-scope servers, read only.

    Args:
        project_dir: The project whose `.mcp.json` is being adopted (its local scope is the one checked).
        state_path: Claude Code's state file (see `claude_state_path`).

    Returns:
        ScopeReport: Empty when the file does not exist; a `warning` when it exists but cannot be read.
    """
    report = ScopeReport(state_path=state_path)
    if not state_path.exists():
        return report
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        report.warning = f"could not read {state_path} ({type(e).__name__}); the user and local scopes were not checked"
        return report
    if not isinstance(state, dict):
        report.warning = f"{state_path} is not a JSON object; the user and local scopes were not checked"
        return report

    found = [ScopeServer(name=name, scope="user") for name in _names(state.get("mcpServers"))]
    projects = state.get("projects")
    if isinstance(projects, dict):
        resolved = project_dir.resolve()
        for key, project in projects.items():
            if isinstance(project, dict) and _same_path(key, resolved):
                found += [ScopeServer(name=name, scope="local") for name in _names(project.get("mcpServers"))]

    report.direct = [server for server in found if server.name != GATEWAY_NAME]
    report.gateway_entries = [server for server in found if server.name == GATEWAY_NAME]
    return report
