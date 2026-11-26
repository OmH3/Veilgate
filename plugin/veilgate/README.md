# Veilgate for Claude Code (beta)

This plugin registers one MCP server, `veilgate` (Claude Code shows it as `plugin:veilgate:veilgate`), that starts the Veilgate privacy gateway on the project's
`policy.yaml`. It ships the gateway itself (`dist/veilgate-<version>-py3-none-any.whl`), so it names no machine-specific path.

## Install

In a Claude Code session (2.1.275 or later):

    /plugin install veilgate --marketplace OmH3/veilgate-plugin

or from your shell: `claude plugin install veilgate --marketplace OmH3/veilgate-plugin` (2.1.292 or later). Then, in your project, run `/veilgate:setup`.
Needs [uv](https://docs.astral.sh/uv/) on `PATH`. Update later with `claude plugin update veilgate@veilgate`, then run `/veilgate:setup` again.

## Read this first: servers can stay outside protection

- **The plugin does not protect a server by being installed.** The gateway protects the upstreams listed in `policy.yaml`. A server that is still in the project's
  `.mcp.json`, or in the user or local scope of Claude Code, keeps running directly and is reachable without Veilgate.
- **That includes the case where the plugin starts without a hand-off.** If the project has a `policy.yaml` but nothing was handed off (`veilgate handoff`), the plugin
  starts the gateway beside the direct servers; any server that is both in the policy and still in `.mcp.json` is reachable twice, once without protection.
- With no `policy.yaml` the plugin starts no gateway and nothing in the project is protected. It still shows as connected, with one tool, `veilgate_status`, that says so and points to `/veilgate:setup` (from 0.1.11; before, it showed "Failed to connect").
- The plugin only reports this, it does not change your files. At each start the guard writes `WARNING UNPROTECTED | ...` to `guard.log` (in the plugin's data
  directory), and a SessionStart hook prints a warning naming the servers that run outside Veilgate. Whether Claude Code shows that hook message in a session
  has not been verified. `veilgate handoff --dry-run` in the project lists the servers that bypass the gateway and refuses to hand off while they do.
- Not scanned at all: managed servers, servers provided by other plugins, claude.ai connectors. Check them with `/mcp`.

## Requirements and setup (once per plugin version)

- Claude Code with plugin support (tested on 2.1.318, Windows) and [uv](https://docs.astral.sh/uv/) on `PATH`. uv builds the engine once and runs the plugin's small guard script
  at every start (with `--offline`: it never contacts the package index to do that).
- **Prepare the engine.** Run, from your project directory:
  `uvx --from <plugin directory>/dist/veilgate-<version>-py3-none-any.whl veilgate prepare`
  It checks that uv is on `PATH`, builds a persistent engine environment from the bundled wheel in the plugin's data directory, with its bytecode compiled so the first start is not slower than later ones
  (about 217 MB in 10,700 files, 78 MB of it bytecode; uv's own cache grows by about 156 MB; needs network access to the package index this once; 46 s on an empty uv cache here), and checks that it runs the bundled code. It changes no client config, policy or key, and a failed preparation leaves what worked
  before as it was. Run it again after every plugin update.
- **The plugin refuses to start an engine that is not prepared** (`REFUSED not-prepared` in `guard.log`), and `veilgate handoff` refuses a plugin that is not prepared.
- Normal starts use that prepared environment directly: **no uv resolution and no package index** at start, one launch, no retry or fallback (a second attempt on the client's live
  connection could lose a request the first had read).

## Use

**One step:** run `/veilgate:setup` in Claude Code from the project. It prepares the engine if needed (`scripts/setup_project.py check`), shows which servers move behind
Veilgate and which stay outside, and only after you agree runs `adopt` and `handoff` (`setup_project.py apply`; both back up `.mcp.json` first). Then run `/mcp` and
reconnect `plugin:veilgate:veilgate`. Run it again after a plugin update or after adding a server; it does only what is still missing. The steps below are what it runs.

1. `veilgate prepare` (as above). It prints the prepared engine's path; use that engine for the next two steps so the project entry and the plugin run the same build.
2. `<engine> adopt --client claude-code` moves the servers of the project's `.mcp.json` behind the gateway and writes `policy.yaml`.
3. `<engine> handoff` removes the project's `veilgate` entry so this plugin is the only gateway. It checks first that the plugin's engine is prepared and runs and is the same build
   as the entry (`--accept-engine-change` overrides a different build, never a missing preparation), that uv is on `PATH`, that the entry uses this project's `policy.yaml`, and that
   no direct copy of a policy server remains. It backs up `.mcp.json` first; `veilgate handoff --restore` puts the entry back. Both keep the project protected.
4. `veilgate adopt --restore` puts your ORIGINAL servers back outside Veilgate (it removes protection). It is refused while this plugin is enabled; disable the plugin first.

A project with an adopted `veilgate` entry in `.mcp.json` is served by that entry; the plugin then refuses to start a second gateway (`REFUSED duplicate` in `guard.log`).

## When it fails

What Claude Code shows is not the reason: a plugin that cannot start shows `Failed to connect: CONNECTION_CLOSED` (measured), and a server that never answers shows
`connection timed out after 30000ms`. The reason is in `guard.log`, in the plugin's data directory, `<Claude Code config directory>/plugins/data/veilgate-<marketplace>/`:
- `REFUSED not-prepared`: run `/veilgate:setup` (or `veilgate prepare`; needs uv, and network access once), then `/mcp` to reconnect. This is also what you see right after a plugin update. Until then the plugin shows as connected with only the `veilgate_status` tool.
- `FAILED launcher-exited` / `FAILED launcher-not-started`: the prepared engine did not run; `veilgate prepare --force` builds a new one.
- **uv missing:** nothing of the plugin can run, so it writes no log; the status is `CONNECTION_CLOSED` within a second or two. `veilgate prepare` and `veilgate handoff` say so
  clearly. Install uv and put it on `PATH` for Claude Code.
- **No network:** preparation needs it once; after that the plugin starts without it, whatever the state of the package index or uv's cache (measured).
- A failed preparation or start changes nothing you own (settings, policy, `.mcp.json`, keys).
- **`! Connected · tools fetch failed — Request timed out` in `claude mcp list`** means the gateway answered `initialize` but not `tools/list` in time. Measured here (`claude mcp list`, Claude Code
  2.1.318): a server may take 14 s to start and still pass, but a `tools/list` that takes about 4 s fails (3 s passes); `MCP_TIMEOUT` does not change that, and the documentation names no setting for it. The gateway's first
  `tools/list` used to spawn every stdio upstream, which took 3.4–4.9 s here and sometimes crossed that line. The gateway now starts the stdio upstreams **before it answers `initialize`** (at most 10 s,
  `VEILGATE_UPSTREAM_WARM_UP_SECONDS`, 0 turns it off): `initialize` takes about 7.5 s instead of 4.5 s, and the first `tools/list` 0.1 s. An upstream that starts slower than the budget is probed by `tools/list` as before,
  so a very slow upstream (for example one started through `npx`) can still show this status. Whether an interactive session uses the same limits has not been tested.

## Updating

Replace the plugin directory with the new release, then `claude plugin marketplace update` and `claude plugin update veilgate@<marketplace>`, then run `veilgate prepare` again
(the plugin refuses to start the old engine, and says why). Policy, saved grants, approval history and keys live outside the plugin and are not touched; the previous engine
environment is kept until the new one is verified, and the newest older one is kept after that.
