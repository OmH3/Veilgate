---
description: Set up Veilgate for this project - prepare the engine and move the project's MCP servers behind the gateway
allowed-tools: Bash(uv run --no-project --quiet "${CLAUDE_PLUGIN_ROOT}/scripts/setup_project.py":*)
---

Set up the Veilgate privacy gateway for the current project. Follow these steps exactly and do nothing else to the project's files.

1. Run this command from the project directory and show the user its output:

   `uv run --no-project --quiet "${CLAUDE_PLUGIN_ROOT}/scripts/setup_project.py" check`

   It prepares the engine if needed (the first time it downloads about 300 MB and needs network access) and reports a plan. It changes nothing in the project.

2. If the output contains `FAILED`, `ALREADY SET UP` or `NOTHING TO SET UP`, stop and summarise for the user in two or three lines what it said and what they can do. Do not run step 3.

3. If it contains `READY`, summarise the plan in a few lines: which servers move behind Veilgate, and any `WARNING UNPROTECTED` servers that stay outside. Say that after `apply` the project's `.mcp.json` keeps no entry for them (adopt moves them into `policy.yaml`, then the hand-off removes the temporary `veilgate` entry so this plugin serves the project). Ask the user whether to apply it. Only if they say yes, run the command below (Claude Code may ask them to allow it; that prompt is their confirmation):

   `uv run --no-project --quiet "${CLAUDE_PLUGIN_ROOT}/scripts/setup_project.py" apply`

4. After `apply`, tell the user in a few lines what changed, where the backup of `.mcp.json` is (from the output), how to undo it, and that they must run `/mcp` and reconnect `plugin:veilgate:veilgate` (or start a new session) for the gateway to start.

Never edit `.mcp.json`, `policy.yaml` or Claude Code settings yourself, and never run other `veilgate` commands as part of this setup.
