# Veilgate plugin for Claude Code (local prototype)

A Claude Code plugin that registers **one** MCP server, `veilgate` (Claude Code names it `plugin:veilgate:veilgate`), which starts the
gateway on the project's `policy.yaml`. Local only: nothing here is published or committed, and the engine is unchanged.

## Pieces

| File | Role |
|---|---|
| `veilgate/.claude-plugin/plugin.json` | Plugin manifest |
| `veilgate/scripts/gateway_guard.py` | The MCP server command: refuses to start a second gateway; with no policy or no prepared engine serves a one-tool setup notice (`veilgate_status`); else runs `<launcher> run --config <project>/policy.yaml` |
| `veilgate/commands/setup.md` | `/veilgate:setup`: runs `setup_project.py check`, shows the plan, asks, then runs `setup_project.py apply` |
| `veilgate/scripts/setup_project.py` | Prepares the engine from the bundled wheel, then `adopt` + `handoff` with the prepared engine (no path typed); `check` writes nothing |
| `build_marketplace.py` | Builds the local marketplace and the plugin's `.mcp.json` from the launcher `veilgate.launcher.resolve_launcher()` picks for the installed build, verified before anything is written |

The generated `.mcp.json` holds absolute paths of this machine's environment (a local build is started through that environment's own
executable, as `adopt` does), so the built marketplace is not stored here. A published release would be pinned through uvx instead; that path
was not run.

## Portable release (published as marketplace `veilgate` at github.com/OmH3/veilgate-plugin)

`python plugin/build_release.py <output dir>` (a Python with veilgate installed and `uv` on PATH) builds `veilgate-marketplace-<version>/`, `veilgate-plugin-<version>.zip` and
`SHA256SUMS.txt`. The gateway travels inside the plugin as a wheel built from the working tree (its code digest is checked against the tree's); the plugin's `.mcp.json`
names only `uv` and `${CLAUDE_PLUGIN_ROOT}` (the guard runs with `uv run --offline`), and the build stops if the package contains the build machine's own paths or any absolute path. It also ships a
SessionStart hook (`scripts/status_notice.py`) and a user README (`veilgate/README.md`). Needs on the installing machine: Claude Code, `uv`, and, **once per plugin version**,
`veilgate prepare` (W9g): it checks uv and builds a persistent engine environment from the bundled wheel in the plugin's data directory, which needs network access to the package
index that one time. Normal starts use that environment directly, with no uv resolution and no index, and the guard refuses (`REFUSED not-prepared`) when it is missing or belongs to
another plugin version; `veilgate handoff` refuses an unprepared plugin. **Direct servers can stay outside protection, including when the plugin starts without a hand-off** (the guard logs `WARNING UNPROTECTED`, the hook
names them, `veilgate handoff --dry-run` refuses while they bypass the gateway); see `veilgate/README.md`. `build_marketplace.py` below remains the machine-specific development build.
The step-by-step test records of the development workstreams are kept outside this repository.

## Build and install (use an isolated profile for tests)

```
python plugin/build_marketplace.py <marketplace dir>        # the python of the environment Veilgate is installed in
set CLAUDE_CONFIG_DIR=<isolated profile dir>                # cmd; PowerShell: $env:CLAUDE_CONFIG_DIR = "..."
claude plugin validate <marketplace dir>
claude plugin marketplace add <marketplace dir>
claude plugin install veilgate@veilgate-local
claude plugin list
```
Remove: `claude plugin uninstall veilgate`, then `claude plugin marketplace remove veilgate-local`.

## One gateway per project

The project needs a `policy.yaml` (`veilgate adopt --client claude-code` writes it and rewires `.mcp.json`). Then exactly one registration
may exist:

- **A. The adopted project entry** stays in `.mcp.json`. The plugin refuses to start (`REFUSED duplicate`, shown as "Failed to connect").
- **P. The plugin is the gateway:** after `adopt`, run `veilgate handoff` in the project. It removes only the project's `veilgate` entry from
  `.mcp.json` (the originals live in `policy.yaml`), so the plugin starts the gateway. It first backs up `.mcp.json` (`.mcp.veilgate-handoff.bak.<time>.json`,
  apart from adopt's own backups), is refused with nothing changed unless the plugin is installed and enabled, the entry runs this project's
  `policy.yaml`, no `veilgate` server exists in the user or local scope, and no other server in `.mcp.json` is also an upstream in the policy
  (a direct copy would bypass the gateway), and changes nothing when run again.
  `veilgate handoff --dry-run` only reports; `veilgate handoff --restore` puts the entry back (servers added since stay).
  **Engine check:** it runs the plugin's launcher and the entry's launcher with `version`. A launcher that does not run is always a refusal (the project would be
  left with no working gateway); a different build (version or package path) is refused too, naming both, unless you pass `--accept-engine-change`
  (an older plugin build is called out as such). Servers that stay in `.mcp.json` and are not in the policy are reported as UNPROTECTED.

## Restoring protection is not removing it

- `veilgate handoff` and `veilgate handoff --restore` switch which entry runs the gateway. Both print `PROTECTION UNCHANGED`.
- `veilgate adopt --restore` puts your ORIGINAL servers back into `.mcp.json`, outside Veilgate. With the plugin enabled for the project it is refused
  (nothing changes) and points to `handoff --restore`. To remove protection on purpose, disable the plugin first (`claude plugin disable veilgate`); then it runs
  and prints `PROTECTION REMOVED | <servers> now run directly, outside Veilgate`. Claude Code asks you to approve project-scope servers before it runs them.
- To protect them again: `veilgate adopt --client claude-code`, then `veilgate handoff`.
- If the plugin is enabled again while the originals are still direct, the plugin's guard does not notice (it starts beside them); `veilgate handoff --dry-run` does,
  and refuses.

The cycle is repeatable: add a server, `veilgate adopt --client claude-code` (merges it, re-adds the project entry; the plugin refuses while
both exist, so one gateway runs), then `veilgate handoff` again.

## Upgrading the plugin

Rebuild the marketplace into the same directory with the new build (`python plugin/build_marketplace.py <marketplace dir>`), then
`claude plugin marketplace update veilgate-local` and `claude plugin update veilgate@veilgate-local` (Claude Code says to restart to apply).
The user's data lives outside the plugin (`policy.yaml`, `policy.learned.yaml`, `veilgate.db`, the keyring) and is not touched; the plugin's
own data directory (`guard.log`) survives an update, and `claude plugin uninstall --keep-data` keeps it. Each `START` line of `guard.log` names the
plugin version that served the session. A local-directory marketplace is read in place, so an update swaps the files there; an upgrade through a
git-hosted marketplace (copy kept in the plugin cache per version) was not run.

The guard refuses, and starts nothing, when there is no `policy.yaml` (`REFUSED no-policy`) or when a server named `veilgate`
(any case) is defined in the project's `.mcp.json`, or the user or local scope of Claude Code (`REFUSED duplicate`). Decisions go to stderr and
to `guard.log` in the plugin data directory (`<profile>/plugins/data/veilgate-veilgate-local/`).

## Known limits

- The check is by name. A gateway registered under another name is not seen.
- A project entry that is still "Pending approval" counts as a registration: until it is approved, no gateway runs at all.
- Claude Code retried a refused plugin server once in every run (two log lines per attempt). That is observed, not documented.
- `adopt` does not know about the plugin. It always writes the project entry; its `NOT SCANNED` line only mentions plugin servers.
- Not scanned for direct servers: managed servers, servers from other plugins, claude.ai connectors.
- Run on Windows with Claude Code 2.1.318 (package checks) and 2.1.319 (real model sessions, via `tests/model_harness/`) only. Approvals in those sessions were decided through the signed store; the native approval window and the Tk companion window were not operated by a person in a model session.

## Two version numbers
The plugin (`.claude-plugin/plugin.json`) and the engine wheel it bundles (`pyproject.toml`) have separate numbers and need not match. The plugin number names the package and keys the prepared engine environment; the wheel is tied to the plugin by its code digest (`build_release.py` refuses a wheel that is not the working tree's). See `docs/release-gates.md`.
