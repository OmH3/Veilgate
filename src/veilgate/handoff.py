"""Hand a Claude Code project's gateway over from `adopt` to the Veilgate plugin, and back (W9c, W9d).

`adopt --client claude-code` registers the gateway as a `veilgate` server in the project's `.mcp.json`. The plugin registers one too
(`plugin:veilgate:veilgate`) and refuses to start while another `veilgate` registration exists, so with both present the plugin does nothing.
`handoff` removes the project entry so that the plugin serves the project; `handoff --restore` puts it back. Both keep the project protected.
Putting the ORIGINAL servers back (`adopt --restore`) is a different act: it removes protection, and with the plugin enabled it is refused (see `restore_would_expose`).

Rules:
- Only the project's `veilgate` entry (any case) is removed; every other server and key in `.mcp.json` stays as it is.
- Refused, with nothing changed, unless: the plugin is installed and enabled (else no gateway would run); the plugin's launcher runs (it is run with
  `version`; for a plugin that starts the engine prepared by `veilgate prepare`, that means the preparation succeeded and still matches the plugin's bundled wheel,
  and uv is on PATH, which its guard needs); that launcher is the same build as the entry's, unless `accept_engine_change` says the change is on purpose; the entry's `--config` is
  this project's `policy.yaml` (the plugin always reads that file) and that policy exists; no `veilgate` server is defined in the user or local scope
  of Claude Code (it would keep the plugin from starting); and no other server in `.mcp.json` is also an upstream in the policy (the direct copy would
  bypass the gateway). Other servers that stay in `.mcp.json` are reported as outside Veilgate.
- The exact bytes of `.mcp.json` are backed up first, in their own family (`.veilgate-handoff.bak`, apart from adopt's, so `adopt --restore` still
  finds the original config); the file is written atomically; a file that changed since it was read is not overwritten; one lock file.
- Repeatable: with no entry left and the plugin healthy, `handoff` changes nothing and writes no backup.
- `--restore` re-adds the entry from the newest handoff backup that holds one, into the current file (servers added since stay). With an
  entry present it changes nothing. The plugin then refuses to start, so one gateway runs.

Known limits: "same build" means `veilgate version` reports the same version and the same code digest for both launchers (the same package path
when one of them is an older build that reports no digest); a build that cannot run is reported, not guessed. A later settings scope overriding `enabledPlugins` is applied as scopes normally merge (user, then project, then local;
the last wins); that is not verified for this key. The plugin is matched by the name before `@`, whichever marketplace it came from. A direct
duplicate is recognised by the same command and arguments (or url) as a policy upstream; a renamed or wrapped copy is not.
"""

import json
import os
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from veilgate.adopt import (
    GATEWAY_NAME,
    _gateway_config_arg,
    adoption_lock,
    atomic_write,
    list_backups,
    read_if_exists,
    render_client,
    write_backup,
)
from veilgate.build_info import BuildInfo
from veilgate.exceptions import ConfigError
from veilgate.integrations.claude_code import CONFIG_DIR_ENV, claude_state_path, other_scope_servers
from veilgate.launcher import report_build
from veilgate.prepare import plugin_data_dir, prepared_problem, read_prepared

HANDOFF_MARK = ".veilgate-handoff.bak"
PLUGIN_NAME = "veilgate"
POLICY_FILE = "policy.yaml"
BUILD_TIMEOUT_SECONDS = 120.0


class HandoffState(BaseModel):
    """What a hand-off found. Read only."""

    policy_path: Path
    entry_key: str | None = Field(default=None, description="The project's gateway entry name as written, or None when it has none.")
    plugins: list[str] = Field(default_factory=list, description="Installed and enabled plugin ids named veilgate@...")
    direct: list[str] = Field(default_factory=list, description="Servers other than the gateway that stay in .mcp.json, outside Veilgate.")
    problems: list[str] = Field(default_factory=list, description="Why a hand-off would be refused.")
    notes: list[str] = Field(default_factory=list, description="Things that could not be checked, or were accepted on purpose.")


class HandoffResult(BaseModel):
    """What `hand_off` or `restore_entry` did (or, in a dry run, would do)."""

    action: Literal["handed-off", "already", "restored", "already-registered"]
    backup: Path | None = None
    plugins: list[str] = Field(default_factory=list)
    direct: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


def claude_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Claude Code's user-level directory: `$CLAUDE_CONFIG_DIR` when set, else `~/.claude`."""
    env = os.environ if environ is None else environ
    return Path(env[CONFIG_DIR_ENV]) if env.get(CONFIG_DIR_ENV) else Path.home() / ".claude"


def _read_object(path: Path) -> dict[str, object] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def enabled_plugins(project: Path, config_dir: Path) -> list[str]:
    """Installed plugin ids named `veilgate@...` that are enabled for this project (user, project, local settings; a later scope overrides)."""
    enabled: dict[str, bool] = {}
    for settings in (config_dir / "settings.json", project / ".claude" / "settings.json", project / ".claude" / "settings.local.json"):
        flags = (_read_object(settings) or {}).get("enabledPlugins")
        if isinstance(flags, dict):
            enabled.update({key: value for key, value in flags.items() if isinstance(key, str) and isinstance(value, bool)})
    installed = (_read_object(config_dir / "plugins" / "installed_plugins.json") or {}).get("plugins")
    installed_ids = set(installed) if isinstance(installed, dict) else set()
    return sorted(key for key, on in enabled.items() if on and key.split("@")[0] == PLUGIN_NAME and key in installed_ids)


def plugin_roots(config_dir: Path, plugin_id: str) -> list[Path]:
    """Directories that may hold the installed plugin's files, the one Claude Code reads first. A local-directory marketplace is read in place
    (observed on 2.1.318); for any other source the installed copy is."""
    name, _, marketplace = plugin_id.partition("@")
    known = (_read_object(config_dir / "plugins" / "known_marketplaces.json") or {}).get(marketplace)
    in_place: list[Path] = []
    in_place_first = False
    if isinstance(known, dict):
        source = known.get("source")
        in_place_first = isinstance(source, dict) and source.get("source") == "directory"
        location = known.get("installLocation")
        listed = (_read_object(Path(location) / ".claude-plugin" / "marketplace.json") or {}).get("plugins") if isinstance(location, str) else None
        if isinstance(location, str) and isinstance(listed, list):
            in_place = [Path(location) / entry["source"] for entry in listed if isinstance(entry, dict) and entry.get("name") == name and isinstance(entry.get("source"), str)]
    installed = (_read_object(config_dir / "plugins" / "installed_plugins.json") or {}).get("plugins")
    records = installed.get(plugin_id) if isinstance(installed, dict) else None
    copies = [Path(record["installPath"]) for record in records if isinstance(record, dict) and isinstance(record.get("installPath"), str)] if isinstance(records, list) else []
    return [*in_place, *copies] if in_place_first else [*copies, *in_place]


def plugin_launcher(root: Path) -> list[str] | None:
    """The command (and leading arguments) the plugin's guard starts, from its `.mcp.json`: everything after `--`, with `${CLAUDE_PLUGIN_ROOT}`
    replaced by `root` as Claude Code does. None when it has another shape."""
    servers = (_read_object(root / ".mcp.json") or {}).get("mcpServers")
    server = servers.get(PLUGIN_NAME) if isinstance(servers, dict) else None
    args = server.get("args") if isinstance(server, dict) else None
    if not isinstance(args, list) or "--" not in args:
        return None
    return [str(arg).replace("${CLAUDE_PLUGIN_ROOT}", str(root)) for arg in args[args.index("--") + 1 :]] or None


def entry_launcher(entry: object) -> list[str] | None:
    """The command and leading arguments of a gateway client entry, up to its `run` subcommand. None when it has another shape."""
    command = entry.get("command") if isinstance(entry, dict) else None
    args = entry.get("args", []) if isinstance(entry, dict) else None
    if not isinstance(command, str) or not isinstance(args, list) or "run" not in args:
        return None
    return [command, *(str(arg) for arg in args[: args.index("run")])]


def _version_key(version: str) -> tuple[int, ...] | None:
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        return None


def _is_older(version: str, than: str) -> bool:
    a, b = _version_key(version), _version_key(than)
    return a is not None and b is not None and a < b


def _same_build(a: BuildInfo, b: BuildInfo) -> bool:
    """The same version and the same code: equal digests when both builds report one (wherever they are installed), else the same package path."""
    if a.version != b.version:
        return False
    if a.source_digest and b.source_digest:
        return a.source_digest == b.source_digest
    return os.path.normcase(os.path.normpath(a.package_path)) == os.path.normcase(os.path.normpath(b.package_path))


def _gateway_key(config: Mapping[str, object]) -> str | None:
    servers = config.get("mcpServers")
    return next((name for name in servers if isinstance(name, str) and name.lower() == GATEWAY_NAME), None) if isinstance(servers, dict) else None


def _policy_upstreams(policy: Path) -> list[dict[str, object]]:
    try:
        data = yaml.safe_load(policy.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return []
    upstreams = data.get("upstreams") if isinstance(data, dict) else None
    return [upstream for upstream in upstreams if isinstance(upstream, dict)] if isinstance(upstreams, list) else []


def _as_list(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else []


def _is_upstream(definition: object, upstream: Mapping[str, object]) -> bool:
    if not isinstance(definition, dict):
        return False
    if "url" in definition:
        return bool(definition["url"] == upstream.get("url"))
    return "command" in definition and bool(definition["command"] == upstream.get("command")) and _as_list(definition.get("args")) == _as_list(upstream.get("args"))


def read_client(client_path: Path) -> tuple[bytes, dict[str, object]]:
    """The exact bytes of the client config and what they parse to; ConfigError when it is missing or not a JSON object."""
    try:
        data = client_path.read_bytes()
    except OSError as e:
        raise ConfigError(f"Cannot read '{client_path}' ({type(e).__name__}), nothing was changed.") from e
    try:
        config = json.loads(data)
    except ValueError as e:
        raise ConfigError(f"'{client_path}' is not valid JSON, nothing was changed: {e}") from e
    if not isinstance(config, dict):
        raise ConfigError(f"'{client_path}' is not a JSON object, nothing was changed.")
    return data, config


def _find_launcher(plugins: list[str], config_dir: Path) -> tuple[list[str] | None, str | None, bool]:
    """The plugin's engine command, why there is none, and whether it is a prepared environment. A plugin that names its launcher in `.mcp.json` (the development
    build) uses that. A plugin that starts the engine `veilgate prepare` built uses that environment, which must be intact and belong to the plugin's current wheel."""
    for plugin_id in plugins:
        roots = plugin_roots(config_dir, plugin_id)
        launcher = next((found for root in roots if (found := plugin_launcher(root)) is not None), None)
        if launcher is not None:
            return launcher, None, False
        bundled = next((root for root in roots if (root / "dist").is_dir()), None)
        if bundled is not None:
            prepared = read_prepared(plugin_data_dir(config_dir, plugin_id))
            problem = prepared_problem(prepared, bundled)
            if prepared is not None and problem is None:
                return [prepared.executable], None, True
            return None, f"the plugin's engine is not ready: {problem}. Run `veilgate prepare` (it checks uv and builds the engine once), then hand off again", True
    return None, "the plugin's launcher could not be found (its installed .mcp.json is missing or has another shape), so it cannot be checked; handing off could leave no working gateway", False


def _check_engine(state: HandoffState, entry: object, config_dir: Path, accept_engine_change: bool, timeout: float) -> None:
    """The plugin's launcher must run, and (with an entry present) be the same build as the entry's; problems and notes go on `state`."""
    launcher, problem, prepared_mode = _find_launcher(state.plugins, config_dir)
    if prepared_mode and shutil.which("uv") is None:
        state.problems.append("uv was not found on PATH, and the plugin starts its guard with `uv run`; install uv (https://docs.astral.sh/uv/), then hand off again")
    if launcher is None:
        state.problems.append(problem or "the plugin's launcher could not be found")
        return
    plugin_build, why = report_build(launcher[0], launcher[1:], timeout)
    if plugin_build is None:
        state.problems.append(f"the plugin's launcher does not run ({launcher[0]}: {why}); handing off would leave no working gateway")
        return
    if state.entry_key is None:
        return
    command = entry_launcher(entry)
    entry_build, entry_why = report_build(command[0], command[1:], timeout) if command is not None else (None, "its command line has another shape")
    if entry_build is None:
        state.notes.append(f"the project entry's launcher could not be checked ({entry_why}); the plugin's launcher runs veilgate {plugin_build.version}")
        return
    if _same_build(entry_build, plugin_build):
        return
    digests = f" [code {entry_build.source_digest} vs {plugin_build.source_digest}]" if entry_build.source_digest and plugin_build.source_digest else ""
    change = f"the project entry runs veilgate {entry_build.version} from {entry_build.package_path}, but the plugin would run veilgate {plugin_build.version} from {plugin_build.package_path}{digests}"
    if _is_older(plugin_build.version, entry_build.version):
        change += " (an OLDER version: it may not read data the newer one wrote)"
    if accept_engine_change:
        state.notes.append(f"ENGINE CHANGE accepted on purpose: {change}")
    else:
        state.problems.append(f"{change}; handing off would change the engine that serves this project. Pass --accept-engine-change to do it on purpose")


def inspect_handoff(
    client_path: Path,
    config: Mapping[str, object],
    environ: Mapping[str, str] | None = None,
    accept_engine_change: bool = False,
    build_timeout: float = BUILD_TIMEOUT_SECONDS,
) -> HandoffState:
    """Check the project against the hand-off rules, read only (it runs each launcher once with `version`). `config` is the parsed `.mcp.json`."""
    project = client_path.resolve().parent
    policy = project / POLICY_FILE
    config_dir = claude_config_dir(environ)
    state = HandoffState(policy_path=policy, entry_key=_gateway_key(config))
    state.plugins = enabled_plugins(project, config_dir)
    servers = config.get("mcpServers")
    entry = servers.get(state.entry_key) if state.entry_key is not None and isinstance(servers, dict) else None
    if not state.plugins:
        state.problems.append(
            "the Veilgate plugin is not installed and enabled for this project (checked the user, project and local plugin settings of Claude Code); "
            "without it no gateway would run"
        )
    else:
        _check_engine(state, entry, config_dir, accept_engine_change, build_timeout)
    scopes = other_scope_servers(project, claude_state_path(environ))
    if scopes.warning:
        state.notes.append(scopes.warning)
    for server in scopes.gateway_entries:
        state.problems.append(f"a '{server.name}' server is defined in the {server.scope} scope of Claude Code; it would keep the plugin from starting")
    if not policy.is_file():
        state.problems.append(f"{policy} does not exist; the plugin reads that file")
    wired = _gateway_config_arg(entry) if entry is not None else None
    if wired is not None and (Path(wired) if Path(wired).is_absolute() else project / wired).resolve() != policy.resolve():
        state.problems.append(f"the project's '{state.entry_key}' entry uses the policy '{wired}', not {policy}; the plugin would serve a different policy")
    upstreams = _policy_upstreams(policy)
    for name, definition in (servers if isinstance(servers, dict) else {}).items():
        if name == state.entry_key:
            continue
        state.direct.append(name)
        match = next((upstream for upstream in upstreams if _is_upstream(definition, upstream)), None)
        if match is not None:
            state.problems.append(
                f"'{name}' is registered directly in {client_path.name} and also behind Veilgate (upstream '{match.get('id')}'): the direct copy bypasses the gateway. "
                "Remove it from the file (the policy serves it)"
            )
    return state


def _refusal(state: HandoffState) -> ConfigError:
    return ConfigError("Hand-off refused, nothing was changed:" + "".join(f"{os.linesep}  - {problem}" for problem in state.problems))


def hand_off(client_path: Path, dry_run: bool = False, environ: Mapping[str, str] | None = None, accept_engine_change: bool = False) -> HandoffResult:
    """Remove the project's gateway entry so the plugin serves the project. Nothing is written in a dry run."""
    if dry_run:
        return _hand_off(client_path, True, environ, accept_engine_change)
    with adoption_lock(client_path):
        return _hand_off(client_path, False, environ, accept_engine_change)


def _hand_off(client_path: Path, dry_run: bool, environ: Mapping[str, str] | None, accept_engine_change: bool) -> HandoffResult:
    original, config = read_client(client_path)
    state = inspect_handoff(client_path, config, environ, accept_engine_change)
    if state.problems:
        raise _refusal(state)
    if state.entry_key is None:
        return HandoffResult(action="already", plugins=state.plugins, direct=state.direct, notes=state.notes)
    if dry_run:
        return HandoffResult(action="handed-off", plugins=state.plugins, direct=state.direct, notes=state.notes)
    servers = config["mcpServers"]
    assert isinstance(servers, dict)  # state.entry_key is only set when mcpServers is a mapping
    remaining = {name: definition for name, definition in servers.items() if name != state.entry_key}
    backup = write_backup(client_path, original, HANDOFF_MARK)
    if read_if_exists(client_path) != original:
        raise ConfigError("The file changed while handing off, nothing was overwritten. Run handoff again.")
    atomic_write(client_path, render_client({**config, "mcpServers": remaining}).encode("utf-8"))
    return HandoffResult(action="handed-off", backup=backup, plugins=state.plugins, direct=state.direct, notes=state.notes)


def _newest_entry(client_path: Path) -> tuple[str, object]:
    """The gateway entry in the newest handoff backup that holds one (a safety copy taken during a restore may not)."""
    for backup in reversed(list_backups(client_path, HANDOFF_MARK)):
        config = _read_object(backup)
        key = _gateway_key(config) if config is not None else None
        if config is not None and key is not None:
            servers = config["mcpServers"]
            assert isinstance(servers, dict)
            return key, servers[key]
    raise ConfigError(f"No hand-off backup of '{client_path}' holds a '{GATEWAY_NAME}' entry, nothing was changed.")


def restore_entry(client_path: Path) -> HandoffResult:
    """Put the project's gateway entry back, merged into the current file. With an entry present nothing changes. Protection stays on throughout."""
    with adoption_lock(client_path):
        original = read_if_exists(client_path)
        config = json.loads(original) if original is not None else {}
        if not isinstance(config, dict):
            raise ConfigError(f"'{client_path}' is not a JSON object, nothing was changed.")
        if _gateway_key(config) is not None:
            return HandoffResult(action="already-registered")
        key, entry = _newest_entry(client_path)
        current = config.get("mcpServers")
        servers = current if isinstance(current, dict) else {}
        backup = write_backup(client_path, original, HANDOFF_MARK) if original is not None else None
        if read_if_exists(client_path) != original:
            raise ConfigError("The file changed while restoring, nothing was overwritten. Run handoff --restore again.")
        atomic_write(client_path, render_client({**config, "mcpServers": {**servers, key: entry}}).encode("utf-8"))
        return HandoffResult(action="restored", backup=backup)


def restore_would_expose(client_path: Path, backup: Path | None = None, environ: Mapping[str, str] | None = None) -> tuple[list[str], list[str]]:
    """What `adopt --restore` would do to a project the plugin protects: (enabled plugin ids, servers it would put back outside Veilgate).

    The second list is empty when the backup holds no server besides the gateway (restoring it removes no protection). The backup is the one
    `adopt --restore` would choose (the oldest, unless one is given).
    """
    plugins = enabled_plugins(client_path.resolve().parent, claude_config_dir(environ))
    chosen = backup if backup is not None else next(iter(list_backups(client_path)), None)
    config = _read_object(chosen) if chosen is not None else None
    servers = config.get("mcpServers") if config is not None else None
    exposed = [name for name in servers if isinstance(name, str) and name.lower() != GATEWAY_NAME] if isinstance(servers, dict) else []
    return plugins, exposed
