"""W9c and W9d: handing a Claude Code project's gateway over from `adopt` to the Veilgate plugin, and back; engine check; no silent direct bypass.

Synthetic configs in tmp_path. The real Claude Code profile is never read: every call points CLAUDE_CONFIG_DIR at tmp_path. No launcher is run:
`report_build` is replaced by a table (by default every launcher reports the same build).
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner, Result

from veilgate import handoff as handoff_module
from veilgate.adopt import list_backups
from veilgate.build_info import BuildInfo
from veilgate.cli import app
from veilgate.exceptions import ConfigError
from veilgate.handoff import (
    HANDOFF_MARK,
    entry_launcher,
    hand_off,
    plugin_launcher,
    plugin_roots,
    restore_entry,
)

runner = CliRunner()

NOTES = {"command": "python", "args": ["notes.py"]}
PLUGIN_ID = "veilgate@veilgate-local"


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


SAME_BUILD = BuildInfo(version="0.1.3", package_path="/pkg/veilgate", published=False, reason="local build")
OTHER_BUILD = BuildInfo(version="0.1.3", package_path="/pkg/other", published=False, reason="local build")
PLUGIN_LAUNCHER = "plugin-vg"
BuildTable = dict[str, tuple[BuildInfo | None, str]]


def install_plugin(profile: Path, *, enabled: bool = True, installed: bool = True, launcher: tuple[str, ...] | None = (PLUGIN_LAUNCHER,), directory: bool = True) -> Path:
    """Claude Code's own files, as written by `claude plugin install` (checked on 2.1.318): settings.json, plugins/installed_plugins.json and
    plugins/known_marketplaces.json, plus the plugin's files: in the marketplace directory (read in place) or, for another source, the installed copy."""
    cache = profile / "plugins" / "cache" / "veilgate-local" / "veilgate" / "0.1.3"
    write_json(profile / "settings.json", {"enabledPlugins": {PLUGIN_ID: enabled}})
    record = [{"scope": "user", "installPath": str(cache)}]
    write_json(profile / "plugins" / "installed_plugins.json", {"version": 2, "plugins": {PLUGIN_ID: record} if installed else {}})
    marketplace = profile / "marketplace"
    write_json(marketplace / ".claude-plugin" / "marketplace.json", {"name": "veilgate-local", "plugins": [{"name": "veilgate", "source": "./plugins/veilgate"}]})
    write_json(profile / "plugins" / "known_marketplaces.json", {"veilgate-local": {"source": {"source": "directory" if directory else "github"}, "installLocation": str(marketplace)}})
    servers: dict[str, object] = {"veilgate": {"command": "python", "args": ["guard.py", "--", *launcher]}} if launcher else {}
    root = marketplace / "plugins" / "veilgate" if directory else cache
    write_json(root / ".mcp.json", {"mcpServers": servers})
    return root


@pytest.fixture(autouse=True)
def builds(monkeypatch: pytest.MonkeyPatch) -> BuildTable:
    """What each launcher command reports from `version`; any command not in the table reports the same build."""
    table: BuildTable = {}

    def fake_report(command: str, _prefix: Sequence[str], _timeout: float) -> tuple[BuildInfo | None, str]:
        return table.get(command, (SAME_BUILD, ""))

    monkeypatch.setattr(handoff_module, "report_build", fake_report)
    return table


@pytest.fixture
def profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "profile"
    directory.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(directory))
    install_plugin(directory)
    return directory


@pytest.fixture
def env(profile: Path) -> dict[str, str]:
    return {"CLAUDE_CONFIG_DIR": str(profile)}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A project as `adopt --client claude-code` leaves it: a policy, and a `.mcp.json` whose `veilgate` entry runs on that policy."""
    directory = tmp_path / "proj"
    directory.mkdir()
    (directory / "policy.yaml").write_text("version: '1'\nextends: recommended\n", encoding="utf-8")
    entry = {"command": "veilgate", "args": ["run", "--config", str(directory / "policy.yaml")]}
    write_json(directory / ".mcp.json", {"mcpServers": {"veilgate": entry, "other": NOTES}, "custom": {"keep": True}})
    return directory


def servers(project: Path) -> dict[str, object]:
    return json.loads((project / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]


def test_hand_off_removes_only_the_gateway_entry_and_backs_up_the_exact_bytes(project: Path, env: dict[str, str]) -> None:
    path = project / ".mcp.json"
    before = path.read_bytes()
    result = hand_off(path, environ=env)
    assert result.action == "handed-off" and result.plugins == [PLUGIN_ID]
    assert servers(project) == {"other": NOTES}
    assert json.loads(path.read_text(encoding="utf-8"))["custom"] == {"keep": True}
    assert result.backup is not None and result.backup.read_bytes() == before
    assert list_backups(path, HANDOFF_MARK) == [result.backup]
    assert list_backups(path) == []  # adopt's own backup family is untouched, so `adopt --restore` still finds the original config


def test_hand_off_is_repeatable_and_a_second_run_changes_nothing(project: Path, env: dict[str, str]) -> None:
    path = project / ".mcp.json"
    hand_off(path, environ=env)
    after_first = path.read_bytes()
    second = hand_off(path, environ=env)
    assert second.action == "already" and second.backup is None
    assert path.read_bytes() == after_first
    assert len(list_backups(path, HANDOFF_MARK)) == 1


def test_the_gateway_entry_is_matched_in_any_case(project: Path, env: dict[str, str]) -> None:
    write_json(project / ".mcp.json", {"mcpServers": {"VeilGate": {"command": "veilgate", "args": ["run", "--config", str(project / "policy.yaml")]}, "other": NOTES}})
    hand_off(project / ".mcp.json", environ=env)
    assert servers(project) == {"other": NOTES}


def test_a_dry_run_writes_nothing(project: Path, env: dict[str, str]) -> None:
    path = project / ".mcp.json"
    before = path.read_bytes()
    result = hand_off(path, dry_run=True, environ=env)
    assert result.action == "handed-off" and result.backup is None
    assert path.read_bytes() == before
    assert sorted(p.name for p in project.iterdir()) == [".mcp.json", "policy.yaml"]


@pytest.mark.parametrize("setup", ["not enabled", "not installed", "disabled in the local scope"])
def test_refused_when_the_plugin_would_not_run(setup: str, project: Path, profile: Path, env: dict[str, str]) -> None:
    if setup == "not enabled":
        install_plugin(profile, enabled=False)
    elif setup == "not installed":
        install_plugin(profile, installed=False)
    else:
        write_json(project / ".claude" / "settings.local.json", {"enabledPlugins": {PLUGIN_ID: False}})
    path = project / ".mcp.json"
    before = path.read_bytes()
    with pytest.raises(ConfigError, match="plugin is not installed and enabled"):
        hand_off(path, environ=env)
    assert path.read_bytes() == before
    assert list_backups(path, HANDOFF_MARK) == []
    assert not (project / ".mcp.json.veilgate.lock").exists()


def test_a_plugin_enabled_in_the_project_scope_counts(project: Path, profile: Path, env: dict[str, str]) -> None:
    write_json(profile / "settings.json", {})
    write_json(project / ".claude" / "settings.json", {"enabledPlugins": {PLUGIN_ID: True}})
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_refused_when_the_entry_runs_another_policy(project: Path, tmp_path: Path, env: dict[str, str]) -> None:
    write_json(project / ".mcp.json", {"mcpServers": {"veilgate": {"command": "veilgate", "args": ["run", "--config", str(tmp_path / "elsewhere.yaml")]}}})
    with pytest.raises(ConfigError, match="would serve a different policy"):
        hand_off(project / ".mcp.json", environ=env)
    assert "veilgate" in servers(project)


def test_a_relative_config_argument_is_resolved_against_the_project(project: Path, env: dict[str, str]) -> None:
    write_json(project / ".mcp.json", {"mcpServers": {"veilgate": {"command": "veilgate", "args": ["run", "--config", "policy.yaml"]}}})
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_refused_without_a_policy_file(project: Path, env: dict[str, str]) -> None:
    (project / "policy.yaml").unlink()
    with pytest.raises(ConfigError, match="does not exist"):
        hand_off(project / ".mcp.json", environ=env)


@pytest.mark.parametrize("scope", ["user", "local"])
def test_refused_when_another_scope_defines_the_gateway(scope: str, project: Path, profile: Path, env: dict[str, str]) -> None:
    state: dict[str, object] = {"mcpServers": {}, "projects": {project.resolve().as_posix(): {"mcpServers": {}}}}
    if scope == "user":
        state["mcpServers"] = {"veilgate": NOTES}
    else:
        state["projects"] = {project.resolve().as_posix(): {"mcpServers": {"veilgate": NOTES}}}
    write_json(profile / ".claude.json", state)
    with pytest.raises(ConfigError, match=f"{scope} scope of Claude Code"):
        hand_off(project / ".mcp.json", environ=env)
    assert "veilgate" in servers(project)


def test_a_project_with_no_entry_and_the_plugin_enabled_is_already_handed_off(project: Path, env: dict[str, str]) -> None:
    write_json(project / ".mcp.json", {"mcpServers": {}})
    result = hand_off(project / ".mcp.json", environ=env)
    assert result.action == "already" and result.backup is None


def test_no_entry_and_no_plugin_is_refused_because_no_gateway_would_run(project: Path, profile: Path, env: dict[str, str]) -> None:
    write_json(project / ".mcp.json", {"mcpServers": {}})
    install_plugin(profile, enabled=False)
    with pytest.raises(ConfigError, match="no gateway would run"):
        hand_off(project / ".mcp.json", environ=env)


def test_an_unreadable_client_config_is_an_error(tmp_path: Path, env: dict[str, str]) -> None:
    with pytest.raises(ConfigError, match="Cannot read"):
        hand_off(tmp_path / "missing.json", environ=env)
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid JSON"):
        hand_off(bad, environ=env)


def test_a_file_that_changes_during_the_hand_off_is_not_overwritten(project: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    path = project / ".mcp.json"
    real_backup = handoff_module.write_backup

    def backup_then_edit(source: Path, data: bytes, mark: str) -> Path:
        done = real_backup(source, data, mark)
        source.write_text(json.dumps({"mcpServers": {"veilgate": NOTES, "added-meanwhile": NOTES}}), encoding="utf-8")
        return done

    monkeypatch.setattr(handoff_module, "write_backup", backup_then_edit)
    with pytest.raises(ConfigError, match="changed while handing off"):
        hand_off(path, environ=env)
    assert "added-meanwhile" in servers(project)


def test_a_held_lock_refuses_the_hand_off(project: Path, env: dict[str, str]) -> None:
    lock = project / ".mcp.json.veilgate.lock"
    lock.write_text("pid=1", encoding="utf-8")
    before = (project / ".mcp.json").read_bytes()
    with pytest.raises(ConfigError, match="Another adopt or restore holds"):
        hand_off(project / ".mcp.json", environ=env)
    assert (project / ".mcp.json").read_bytes() == before


def test_restore_puts_the_entry_back_and_keeps_servers_added_since(project: Path, env: dict[str, str]) -> None:
    path = project / ".mcp.json"
    original_entry = servers(project)["veilgate"]
    hand_off(path, environ=env)
    write_json(path, {"mcpServers": {"other": NOTES, "added-later": NOTES}, "custom": {"keep": True}})
    result = restore_entry(path)
    assert result.action == "restored"
    assert servers(project) == {"other": NOTES, "added-later": NOTES, "veilgate": original_entry}
    assert json.loads(path.read_text(encoding="utf-8"))["custom"] == {"keep": True}


def test_restore_changes_nothing_when_an_entry_exists(project: Path) -> None:
    path = project / ".mcp.json"
    before = path.read_bytes()
    result = restore_entry(path)
    assert result.action == "already-registered"
    assert path.read_bytes() == before and list_backups(path, HANDOFF_MARK) == []


def test_restore_without_a_hand_off_backup_is_an_error(project: Path) -> None:
    write_json(project / ".mcp.json", {"mcpServers": {}})
    with pytest.raises(ConfigError, match="No hand-off backup"):
        restore_entry(project / ".mcp.json")


def test_restore_skips_a_safety_copy_that_has_no_entry(project: Path, env: dict[str, str]) -> None:
    path = project / ".mcp.json"
    hand_off(path, environ=env)
    restore_entry(path)  # leaves a safety copy of the file without the entry, newer than the hand-off backup
    write_json(path, {"mcpServers": {"other": NOTES}})  # the user removes the entry by hand
    assert restore_entry(path).action == "restored"
    assert "veilgate" in servers(project)


def test_hand_off_and_restore_can_be_repeated(project: Path, env: dict[str, str]) -> None:
    path = project / ".mcp.json"
    for _ in range(3):
        assert hand_off(path, environ=env).action == "handed-off"
        assert "veilgate" not in servers(project)
        assert restore_entry(path).action == "restored"
        assert "veilgate" in servers(project)
    assert hand_off(path, environ=env).action == "handed-off"


@pytest.mark.usefixtures("profile")
def test_cli_hand_off_dry_run_then_apply_then_again(project: Path) -> None:
    path = str(project / ".mcp.json")
    dry = runner.invoke(app, ["handoff", "--mcp-json", path, "--dry-run"])
    assert dry.exit_code == 0 and "DRY RUN" in dry.output and "veilgate" in servers(project)
    done = runner.invoke(app, ["handoff", "--mcp-json", path])
    assert done.exit_code == 0 and "SUCCESS | Removed the 'veilgate' entry" in done.output and "veilgate" not in servers(project)
    assert "handoff --restore" in done.output
    again = runner.invoke(app, ["handoff", "--mcp-json", path])
    assert again.exit_code == 0 and "Nothing to hand off" in again.output


@pytest.mark.usefixtures("profile")
def test_cli_restore_and_its_no_op(project: Path) -> None:
    path = str(project / ".mcp.json")
    runner.invoke(app, ["handoff", "--mcp-json", path])
    restored = runner.invoke(app, ["handoff", "--restore", "--mcp-json", path])
    assert restored.exit_code == 0 and "Put the 'veilgate' entry back" in restored.output and "veilgate" in servers(project)
    again = runner.invoke(app, ["handoff", "--restore", "--mcp-json", path])
    assert again.exit_code == 0 and "Nothing to restore" in again.output


def test_cli_refusal_exits_1_and_changes_nothing(project: Path, profile: Path) -> None:
    install_plugin(profile, enabled=False)
    before = (project / ".mcp.json").read_bytes()
    result = runner.invoke(app, ["handoff", "--mcp-json", str(project / ".mcp.json")])
    assert result.exit_code == 1 and "Hand-off refused" in result.output
    assert (project / ".mcp.json").read_bytes() == before


# ---- W9d: the engine check


def test_the_same_build_hands_off_without_a_flag(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds["veilgate"] = (SAME_BUILD, "")
    builds[PLUGIN_LAUNCHER] = (SAME_BUILD, "")
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_another_build_is_refused_and_both_builds_are_named(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds[PLUGIN_LAUNCHER] = (OTHER_BUILD, "")
    path = project / ".mcp.json"
    before = path.read_bytes()
    with pytest.raises(ConfigError, match="/pkg/veilgate.*/pkg/other.*--accept-engine-change"):
        hand_off(path, environ=env)
    assert path.read_bytes() == before and list_backups(path, HANDOFF_MARK) == []


def test_another_build_is_accepted_on_purpose_and_the_note_says_so(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds[PLUGIN_LAUNCHER] = (OTHER_BUILD, "")
    result = hand_off(project / ".mcp.json", environ=env, accept_engine_change=True)
    assert result.action == "handed-off" and any("ENGINE CHANGE accepted on purpose" in note for note in result.notes)
    assert "veilgate" not in servers(project)


def test_an_older_plugin_build_is_called_out(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds[PLUGIN_LAUNCHER] = (BuildInfo(version="0.1.2", package_path="/pkg/old", published=False, reason="local"), "")
    with pytest.raises(ConfigError, match="OLDER version"):
        hand_off(project / ".mcp.json", environ=env)


def test_a_plugin_launcher_that_does_not_run_is_refused_even_when_a_change_is_accepted(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds[PLUGIN_LAUNCHER] = (None, "the command 'plugin-vg' was not found")
    before = (project / ".mcp.json").read_bytes()
    with pytest.raises(ConfigError, match="launcher does not run.*no working gateway"):
        hand_off(project / ".mcp.json", environ=env, accept_engine_change=True)
    assert (project / ".mcp.json").read_bytes() == before


def test_a_plugin_whose_launcher_cannot_be_found_is_refused(project: Path, profile: Path, env: dict[str, str]) -> None:
    install_plugin(profile, launcher=None)
    with pytest.raises(ConfigError, match="launcher could not be found"):
        hand_off(project / ".mcp.json", environ=env, accept_engine_change=True)


def test_an_entry_that_does_not_run_is_noted_and_does_not_block(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds["veilgate"] = (None, "the command 'veilgate' was not found")
    result = hand_off(project / ".mcp.json", environ=env)
    assert result.action == "handed-off" and any("project entry's launcher could not be checked" in note for note in result.notes)


def test_a_plugin_that_is_already_handed_off_must_still_have_a_working_launcher(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    hand_off(project / ".mcp.json", environ=env)
    builds[PLUGIN_LAUNCHER] = (None, "it exited with code 1")
    with pytest.raises(ConfigError, match="launcher does not run"):
        hand_off(project / ".mcp.json", environ=env)


def test_the_launchers_are_read_from_the_entry_and_the_plugin() -> None:
    uvx = {"command": "uvx", "args": ["--from", "veilgate==0.1.3", "veilgate", "run", "--config", "policy.yaml"]}
    assert entry_launcher(uvx) == ["uvx", "--from", "veilgate==0.1.3", "veilgate"]
    assert entry_launcher({"command": "veilgate", "args": ["run", "--config", "p.yaml"]}) == ["veilgate"]
    assert entry_launcher({"command": "veilgate", "args": ["serve"]}) is None and entry_launcher("x") is None


def test_the_plugin_launcher_is_whatever_follows_the_separator(tmp_path: Path) -> None:
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"veilgate": {"command": "py", "args": ["guard.py", "--", "uvx", "--from", "veilgate==0.1.3", "veilgate"]}}})
    assert plugin_launcher(tmp_path) == ["uvx", "--from", "veilgate==0.1.3", "veilgate"]
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"veilgate": {"command": "veilgate", "args": ["run"]}}})
    assert plugin_launcher(tmp_path) is None


def test_a_directory_marketplace_is_read_in_place_and_another_source_from_the_installed_copy(profile: Path) -> None:
    in_place = install_plugin(profile, directory=True)
    assert plugin_roots(profile, PLUGIN_ID)[0] == in_place
    copy = install_plugin(profile, directory=False)
    assert plugin_roots(profile, PLUGIN_ID)[0] == copy and copy != in_place


# ---- W9d: no silent direct bypass


def write_policy(project: Path, upstreams: list[dict[str, object]]) -> None:
    (project / "policy.yaml").write_text(yaml.safe_dump({"version": "1", "extends": "recommended", "upstreams": upstreams}), encoding="utf-8")


def test_a_server_that_is_also_a_policy_upstream_is_refused_as_a_direct_bypass(project: Path, env: dict[str, str]) -> None:
    write_policy(project, [{"id": "notes", "transport": "stdio", "command": "python", "args": ["notes.py"]}])
    path = project / ".mcp.json"
    before = path.read_bytes()
    with pytest.raises(ConfigError, match="'other' is registered directly.*also behind Veilgate.*bypasses the gateway"):
        hand_off(path, environ=env)
    assert path.read_bytes() == before


def test_the_bypass_is_found_when_nothing_is_left_to_hand_off_and_in_a_dry_run(project: Path, env: dict[str, str]) -> None:
    write_policy(project, [{"id": "notes", "transport": "stdio", "command": "python", "args": ["notes.py"]}])
    write_json(project / ".mcp.json", {"mcpServers": {"notes": NOTES}})  # the state after `adopt --restore`: the originals are back
    for dry in (False, True):
        with pytest.raises(ConfigError, match="bypasses the gateway"):
            hand_off(project / ".mcp.json", dry_run=dry, environ=env)


def test_a_remote_server_is_matched_by_its_url(project: Path, env: dict[str, str]) -> None:
    write_policy(project, [{"id": "hosted", "transport": "http", "url": "https://example.invalid/mcp"}])
    write_json(project / ".mcp.json", {"mcpServers": {"hosted": {"type": "http", "url": "https://example.invalid/mcp"}}})
    with pytest.raises(ConfigError, match="'hosted' is registered directly"):
        hand_off(project / ".mcp.json", environ=env)


def test_a_server_that_is_not_in_the_policy_stays_and_is_reported_as_outside_veilgate(project: Path, env: dict[str, str]) -> None:
    write_policy(project, [{"id": "mail", "transport": "stdio", "command": "python", "args": ["mail.py"]}])
    result = hand_off(project / ".mcp.json", environ=env)
    assert result.action == "handed-off" and result.direct == ["other"]
    assert servers(project) == {"other": NOTES}


@pytest.mark.usefixtures("profile")
def test_cli_hand_off_names_the_servers_that_stay_outside_veilgate(project: Path) -> None:
    done = runner.invoke(app, ["handoff", "--mcp-json", str(project / ".mcp.json")])
    assert done.exit_code == 0 and "UNPROTECTED: other stays in" in done.output and "PROTECTION UNCHANGED" in done.output


# ---- W9d: restoring protection is not removing it

ORIGINALS = {"mcpServers": {"notes": NOTES, "mail": {"command": "python", "args": ["mail.py"]}}}


def with_original_backup(project: Path, content: dict[str, object] | None = None) -> Path:
    """The backup `adopt` leaves of the config it rewired (its own family)."""
    backup = project / ".mcp.veilgate.bak.20260101T000000000000Z.json"
    write_json(backup, ORIGINALS if content is None else content)
    return backup


def adopt_restore(project: Path) -> Result:
    return runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "--restore"])


@pytest.mark.usefixtures("profile")
def test_adopt_restore_is_refused_while_the_plugin_is_enabled_and_changes_nothing(project: Path) -> None:
    with_original_backup(project)
    before = {p.name: p.read_bytes() for p in project.iterdir()}
    result = adopt_restore(project)
    assert result.exit_code == 1
    assert "REMOVE protection" in result.output and "notes, mail" in result.output and "handoff --restore" in result.output and "claude plugin disable veilgate" in result.output
    assert {p.name: p.read_bytes() for p in project.iterdir()} == before


@pytest.mark.usefixtures("profile")
def test_adopt_restore_is_allowed_when_the_backup_holds_no_server_besides_the_gateway(project: Path) -> None:
    with_original_backup(project, {"mcpServers": {"veilgate": {"command": "veilgate", "args": ["run"]}}})
    result = adopt_restore(project)
    assert result.exit_code == 0 and "PROTECTION REMOVED" not in result.output


def test_adopt_restore_with_the_plugin_disabled_says_protection_is_removed_and_leaves_the_policy_alone(project: Path, profile: Path) -> None:
    install_plugin(profile, enabled=False)
    with_original_backup(project)
    policy_before = (project / "policy.yaml").read_bytes()
    result = adopt_restore(project)
    assert result.exit_code == 0 and "PROTECTION REMOVED | notes, mail now run directly, outside Veilgate" in result.output
    assert set(servers(project)) == {"notes", "mail"} and (project / "policy.yaml").read_bytes() == policy_before


@pytest.mark.usefixtures("profile")
def test_the_guard_applies_to_claude_code_only(project: Path) -> None:
    with_original_backup(project)
    result = runner.invoke(app, ["adopt", "--client", "cursor", "--mcp-json", str(project / ".mcp.json"), "--restore"])
    assert result.exit_code == 0 and "PROTECTION REMOVED" in result.output


@pytest.mark.usefixtures("profile")
def test_handoff_restore_and_adopt_restore_are_told_apart(project: Path) -> None:
    path = str(project / ".mcp.json")
    runner.invoke(app, ["handoff", "--mcp-json", path])
    kept = runner.invoke(app, ["handoff", "--restore", "--mcp-json", path])
    assert kept.exit_code == 0 and "PROTECTION UNCHANGED" in kept.output and "REMOVES protection" in kept.output
    assert "PROTECTION REMOVED" not in kept.output


def test_the_whole_cycle_never_changes_the_policy_or_saved_grants(project: Path, profile: Path, env: dict[str, str]) -> None:
    (project / "policy.learned.yaml").write_text("grants: []\n", encoding="utf-8")
    owned = {name: (project / name).read_bytes() for name in ("policy.yaml", "policy.learned.yaml")}
    with_original_backup(project)
    path = project / ".mcp.json"
    hand_off(path, environ=env)
    assert adopt_restore(project).exit_code == 1  # plugin enabled: refused
    restore_entry(path)
    install_plugin(profile, enabled=False)
    assert adopt_restore(project).exit_code == 0  # plugin disabled: protection removed on purpose
    assert {name: (project / name).read_bytes() for name in owned} == owned


# ---- W9e: the same code in two places is the same build


def build(path: str, digest: str) -> tuple[BuildInfo, str]:
    return BuildInfo(version="0.1.3", package_path=path, published=False, reason="local build", source_digest=digest), ""


def test_the_same_code_in_two_places_is_the_same_build(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds["veilgate"] = build("/env/site-packages/veilgate", "abc123")
    builds[PLUGIN_LAUNCHER] = build("/uv-cache/archive/veilgate", "abc123")
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_different_code_at_the_same_path_is_another_build_and_both_digests_are_shown(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds["veilgate"] = build("/pkg/veilgate", "aaa111")
    builds[PLUGIN_LAUNCHER] = build("/pkg/veilgate", "bbb222")
    with pytest.raises(ConfigError, match=r"\[code aaa111 vs bbb222\].*--accept-engine-change"):
        hand_off(project / ".mcp.json", environ=env)


def test_a_build_that_reports_no_digest_is_compared_by_package_path(project: Path, env: dict[str, str], builds: BuildTable) -> None:
    builds["veilgate"] = build("/pkg/veilgate", "")
    builds[PLUGIN_LAUNCHER] = build("/pkg/elsewhere", "bbb222")
    with pytest.raises(ConfigError, match="would change the engine"):
        hand_off(project / ".mcp.json", environ=env)
    builds[PLUGIN_LAUNCHER] = build("/pkg/veilgate", "bbb222")
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_the_plugin_root_is_expanded_in_the_launcher_the_way_claude_code_does(tmp_path: Path) -> None:
    args = ["run", "--no-project", "${CLAUDE_PLUGIN_ROOT}/scripts/gateway_guard.py", "--", "uvx", "--from", "${CLAUDE_PLUGIN_ROOT}/dist/w.whl", "veilgate"]
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"veilgate": {"command": "uv", "args": args}}})
    assert plugin_launcher(tmp_path) == ["uvx", "--from", f"{tmp_path}/dist/w.whl", "veilgate"]


# ---- W9g: a plugin that starts the engine prepared by `veilgate prepare`


def install_prepared_plugin(profile: Path, *, prepared: bool = True, wheel_matches: bool = True, uv: bool = True, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The plugin's files as the portable package ships them (a guard-only `.mcp.json`, a bundled wheel) plus, when `prepared`, the record `veilgate prepare` leaves in the
    plugin's data directory. Returns the prepared engine's executable."""
    root = install_plugin(profile, launcher=None)  # Claude Code's own files and a plugin root whose .mcp.json names no launcher
    write_json(root / ".mcp.json", {"mcpServers": {"veilgate": {"command": "uv", "args": ["run", "--no-project", "--offline", "--quiet", "${CLAUDE_PLUGIN_ROOT}/scripts/gateway_guard.py"]}}})
    wheel = root / "dist" / "veilgate-0.1.3-py3-none-any.whl"
    wheel.parent.mkdir(parents=True, exist_ok=True)
    wheel.write_bytes(b"wheel bytes")
    data = profile / "plugins" / "data" / "veilgate-veilgate-local"
    engine = data / "engine" / "env-1" / "Scripts" / "veilgate.exe"
    engine.parent.mkdir(parents=True, exist_ok=True)
    engine.write_bytes(b"")
    if prepared:
        import hashlib

        sha = hashlib.sha256(wheel.read_bytes()).hexdigest() if wheel_matches else "0" * 64
        record = {"plugin_version": "0.1.6", "wheel": wheel.name, "wheel_sha256": sha, "code_digest": "abc", "executable": str(engine), "env": "env-1", "prepared_at": "2026-11-08T00:00:00+00:00"}
        write_json(data / "engine" / "prepared.json", record)
    monkeypatch.setattr(handoff_module.shutil, "which", lambda _name: "/fake/bin/uv" if uv else None)
    return engine


def test_a_prepared_engine_is_what_the_hand_off_checks_and_compares(project: Path, profile: Path, env: dict[str, str], builds: BuildTable, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = install_prepared_plugin(profile, monkeypatch=monkeypatch)
    builds[str(engine)] = build("/data/engine/env-1", "abc123")
    builds["veilgate"] = build("/elsewhere/entry-env", "abc123")  # same code in another place
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_an_engine_that_was_not_prepared_refuses_the_hand_off_and_the_flag_does_not_help(project: Path, profile: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    install_prepared_plugin(profile, prepared=False, monkeypatch=monkeypatch)
    path = project / ".mcp.json"
    before = path.read_bytes()
    for flag in (False, True):
        with pytest.raises(ConfigError, match="engine is not ready.*has not been prepared.*veilgate prepare"):
            hand_off(path, environ=env, accept_engine_change=flag)
    assert path.read_bytes() == before and list_backups(path, HANDOFF_MARK) == []


def test_an_engine_prepared_for_an_older_plugin_version_refuses_the_hand_off(project: Path, profile: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    install_prepared_plugin(profile, wheel_matches=False, monkeypatch=monkeypatch)
    with pytest.raises(ConfigError, match="another version of this plugin"):
        hand_off(project / ".mcp.json", environ=env)


def test_a_missing_uv_refuses_the_hand_off_even_when_the_engine_is_prepared(project: Path, profile: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    install_prepared_plugin(profile, uv=False, monkeypatch=monkeypatch)
    with pytest.raises(ConfigError, match="uv was not found on PATH.*uv run"):
        hand_off(project / ".mcp.json", environ=env)


def test_a_plugin_that_is_not_prepared_and_a_missing_uv_are_both_reported(project: Path, profile: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    install_prepared_plugin(profile, prepared=False, uv=False, monkeypatch=monkeypatch)
    with pytest.raises(ConfigError) as refused:
        hand_off(project / ".mcp.json", environ=env)
    assert "uv was not found on PATH" in str(refused.value) and "engine is not ready" in str(refused.value)


def test_a_plugin_that_names_its_own_launcher_needs_neither_preparation_nor_uv(project: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(handoff_module.shutil, "which", lambda _name: None)
    assert hand_off(project / ".mcp.json", environ=env).action == "handed-off"


def test_a_project_already_handed_off_is_refused_when_the_engine_is_no_longer_prepared(project: Path, profile: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    engine = install_prepared_plugin(profile, monkeypatch=monkeypatch)
    hand_off(project / ".mcp.json", environ=env)
    engine.unlink()
    with pytest.raises(ConfigError, match="executable is missing"):
        hand_off(project / ".mcp.json", environ=env)
