"""SessionStart hook of the Veilgate plugin: says, when a session starts, which servers in this project run OUTSIDE Veilgate.

The plugin's gateway protects what is in `policy.yaml`; it does not move servers behind it. A server that stays in `.mcp.json` (never adopted, left direct on
purpose, added later) or in the user or local scope of Claude Code is reachable without Veilgate, including when the plugin starts without a hand-off.
This prints one JSON object on stdout (`systemMessage`, a warning for the user, and `hookSpecificOutput.additionalContext`, the same text for Claude), and
nothing at all when no server runs outside Veilgate. Whether Claude Code shows `systemMessage` for SessionStart in a real session has not been verified.
Standard library only (see `_state.py`). Not scanned: managed servers, servers from other plugins, claude.ai connectors.
"""

import json
import os
import sys
from pathlib import Path

import gateway_guard
from _state import POLICY_FILE, project_dir, scan_project

SHOWN = 10
SETUP = "Run /veilgate:setup to fix this in one step"


def not_prepared(project: Path) -> str | None:
    """When the plugin should serve the project but its engine is not prepared (first install, or after a plugin update), say so. Needs the data directory."""
    if not os.environ.get("CLAUDE_PLUGIN_DATA") or not (project / POLICY_FILE).is_file():
        return None
    launcher, why = gateway_guard.prepared_launcher()
    return None if launcher else f"VEILGATE: the plugin's gateway cannot start: {why}. {SETUP} (it prepares the engine; needs network access once)."


def message(project: Path) -> str | None:
    found = scan_project(project)
    if not found.direct:
        return None if found.registrations else not_prepared(project)
    names = ", ".join(found.direct[:SHOWN]) + (f" and {len(found.direct) - SHOWN} more" if len(found.direct) > SHOWN else "")
    if not (project / POLICY_FILE).is_file():
        state = f"There is no {POLICY_FILE} here, so the Veilgate plugin's gateway cannot start and NOTHING in this project is protected. {SETUP} (or run `veilgate adopt --client claude-code`, then `veilgate handoff`)."
    elif found.registrations:
        state = f"A gateway entry in {found.registrations[0]} serves this project and the plugin stays idle, but the servers above were not moved behind it: {SETUP} (or run `veilgate adopt --client claude-code` to adopt them)."
    else:
        state = (
            f"The plugin starts the gateway on {POLICY_FILE}, but nothing moved these servers behind it: any that are also in the policy are reachable twice, once "
            f"without protection. Run `veilgate handoff --dry-run` in the project to see which, or {SETUP[0].lower()}{SETUP[1:]}."
        )
    note = f" {found.note}." if found.note else ""
    return f"VEILGATE: {len(found.direct)} server(s) run OUTSIDE Veilgate and are not protected: {names}. {state}{note} Not scanned: managed servers, servers from other plugins, claude.ai connectors."


def main() -> int:
    text = message(project_dir()[0])
    if text is not None:
        print(json.dumps({"systemMessage": text, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
