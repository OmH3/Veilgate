"""W9: Claude Code as an `adopt` target. The project `.mcp.json` is rewired; the user and local scopes are only read and reported.

Synthetic configs in tmp_path; the real `~/.claude.json` is never read: every CLI call points CLAUDE_CONFIG_DIR at tmp_path.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from veilgate.cli import app
from veilgate.integrations.claude_code import claude_state_path, other_scope_servers

runner = CliRunner()

NOTES = {"command": "python", "args": ["notes.py"]}


def write_state(config_dir: Path, project: Path, user: dict[str, object], local: dict[str, object]) -> Path:
    """A `.claude.json` as Claude Code writes it (checked on 2.1.316): user servers on top, local ones under the project path."""
    state = {
        "mcpServers": user,
        "projects": {
            project.resolve().as_posix(): {"mcpServers": local, "enabledMcpjsonServers": []},
            "C:/some/other/project": {"mcpServers": {"elsewhere": NOTES}},
        },
    }
    path = config_dir / ".claude.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    return path


@pytest.fixture
def project(tmp_path: Path) -> Path:
    directory = tmp_path / "proj"
    directory.mkdir()
    (directory / ".mcp.json").write_text(json.dumps({"mcpServers": {"notes": NOTES}}), encoding="utf-8")
    return directory


@pytest.fixture
def profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "profile"
    directory.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(directory))
    return directory


def test_the_state_file_follows_claude_config_dir(tmp_path: Path) -> None:
    assert claude_state_path({"CLAUDE_CONFIG_DIR": str(tmp_path)}) == tmp_path / ".claude.json"
    assert claude_state_path({}) == Path.home() / ".claude.json"
    assert claude_state_path({"CLAUDE_CONFIG_DIR": ""}) == Path.home() / ".claude.json"


def test_user_and_local_servers_are_found_and_other_projects_are_not(profile: Path, project: Path) -> None:
    state = write_state(profile, project, {"u1": NOTES, "u2": NOTES}, {"l1": NOTES})
    report = other_scope_servers(project, state)
    assert [(s.name, s.scope) for s in report.direct] == [("u1", "user"), ("u2", "user"), ("l1", "local")]
    assert report.warning is None


def test_gateway_named_entries_are_kept_apart_from_direct_servers(profile: Path, project: Path) -> None:
    state = write_state(profile, project, {"veilgate": NOTES}, {"veilgate": NOTES, "l1": NOTES})
    report = other_scope_servers(project, state)
    assert [s.name for s in report.direct] == ["l1"]
    assert [(s.name, s.scope) for s in report.gateway_entries] == [("veilgate", "user"), ("veilgate", "local")]


def test_a_missing_state_file_is_empty_and_silent(tmp_path: Path, project: Path) -> None:
    report = other_scope_servers(project, tmp_path / "nope" / ".claude.json")
    assert report.direct == [] and report.warning is None


@pytest.mark.parametrize("content", ["{not json", "[]", '"text"'])
def test_an_unreadable_state_file_is_a_warning_never_silent(profile: Path, project: Path, content: str) -> None:
    path = profile / ".claude.json"
    path.write_text(content, encoding="utf-8")
    report = other_scope_servers(project, path)
    assert report.direct == []
    assert report.warning and "were not checked" in report.warning


def test_a_state_file_with_odd_shapes_does_not_raise(profile: Path, project: Path) -> None:
    path = profile / ".claude.json"
    path.write_text(json.dumps({"mcpServers": ["x"], "projects": {project.resolve().as_posix(): "text", "k": None}}), encoding="utf-8")
    assert other_scope_servers(project, path).direct == []


def test_adopt_claude_code_rewires_the_project_file_and_reports_the_other_scopes(profile: Path, project: Path, tmp_path: Path) -> None:
    state = write_state(profile, project, {"u1": NOTES}, {"l1": NOTES})
    state_before = state.read_bytes()
    policy = tmp_path / "policy.yaml"

    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "-o", str(policy)])

    assert result.exit_code == 0, result.output
    rewired = json.loads((project / ".mcp.json").read_text(encoding="utf-8"))
    assert list(rewired["mcpServers"]) == ["veilgate"]
    assert "UNPROTECTED: u1 (user scope of Claude Code)" in result.output
    assert "UNPROTECTED: l1 (local scope of Claude Code)" in result.output
    assert "Pending approval" in result.output
    assert state.read_bytes() == state_before  # the user and local scopes are never written


def test_adopt_run_by_the_plugin_setup_leaves_out_the_approval_note(profile: Path, project: Path, tmp_path: Path) -> None:
    """/veilgate:setup hands off right after adopt, which removes the project entry the note is about."""
    write_state(profile, project, {}, {})
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "-o", str(tmp_path / "policy.yaml")], env={"VEILGATE_PLUGIN_SETUP": "1"})
    assert result.exit_code == 0, result.output
    assert "Pending approval" not in result.output and "SUCCESS | Rewired" in result.output


def test_adopt_claude_code_defaults_to_the_project_file_in_the_working_directory(
    profile: Path, project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_state(profile, project, {}, {})
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--dry-run", "-o", str(tmp_path / "policy.yaml")])
    assert result.exit_code == 0, result.output
    assert "DRY RUN" in result.output
    assert list(json.loads((project / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]) == ["notes"]  # a dry run writes nothing


UNSCANNED = ("managed-mcp.json", "managedMcpServers", "servers provided by plugins", "claude.ai connectors")


@pytest.mark.usefixtures("profile")
def test_managed_plugin_and_connector_servers_are_always_listed_as_not_scanned(project: Path, tmp_path: Path) -> None:
    """On every Claude Code path (adopt, dry run, nothing to adopt) and even when the state file is missing: this is a gap, so it is never silent."""
    config = str(project / ".mcp.json")
    adopted = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", config, "-o", str(tmp_path / "p.yaml")])
    again = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", config, "-o", str(tmp_path / "p.yaml")])
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"notes": NOTES}}), encoding="utf-8")
    dry = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", config, "--dry-run", "-o", str(tmp_path / "q.yaml")])
    for label, result in (("adopt", adopted), ("nothing to adopt", again), ("dry run", dry)):
        assert result.exit_code == 0, result.output
        assert "NOT SCANNED" in result.output, label
        assert all(item in result.output for item in UNSCANNED), label


def test_the_other_clients_do_not_claim_to_scan_or_not_scan_claude_code(tmp_path: Path) -> None:
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"notes": NOTES}}), encoding="utf-8")
    result = runner.invoke(app, ["adopt", "--client", "cursor", "--mcp-json", str(config), "-o", str(tmp_path / "p.yaml")])
    assert result.exit_code == 0, result.output
    assert "NOT SCANNED" not in result.output


def test_a_dry_run_reports_the_other_scopes_too_and_writes_nothing(profile: Path, project: Path, tmp_path: Path) -> None:
    write_state(profile, project, {"u1": NOTES}, {"l1": NOTES})
    before = (project / ".mcp.json").read_bytes()
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "--dry-run", "-o", str(tmp_path / "p.yaml")])
    assert result.exit_code == 0, result.output
    assert "UNPROTECTED: u1 (user scope of Claude Code)" in result.output
    assert "UNPROTECTED: l1 (local scope of Claude Code)" in result.output
    assert (project / ".mcp.json").read_bytes() == before and not (tmp_path / "p.yaml").exists()


def test_a_local_gateway_entry_is_reported_as_overriding_the_project_one(profile: Path, project: Path, tmp_path: Path) -> None:
    write_state(profile, project, {}, {"veilgate": NOTES})
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "-o", str(tmp_path / "p.yaml")])
    assert result.exit_code == 0, result.output
    assert "takes precedence over the project entry" in result.output


def test_an_unreadable_state_file_does_not_stop_adoption_but_is_reported(profile: Path, project: Path, tmp_path: Path) -> None:
    (profile / ".claude.json").write_text("{broken", encoding="utf-8")
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "-o", str(tmp_path / "p.yaml")])
    assert result.exit_code == 0, result.output
    assert "were not checked" in result.output


def test_direct_servers_in_other_scopes_are_reported_even_when_the_project_file_needs_nothing(profile: Path, project: Path, tmp_path: Path) -> None:
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"veilgate": {"command": "veilgate", "args": ["run"]}}}), encoding="utf-8")
    write_state(profile, project, {"u1": NOTES}, {})
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", str(project / ".mcp.json"), "-o", str(tmp_path / "p.yaml")])
    assert result.exit_code == 0, result.output
    assert "Nothing to adopt" in result.output
    assert "UNPROTECTED: u1 (user scope of Claude Code)" in result.output


def test_the_other_clients_do_not_read_the_claude_code_state(profile: Path, tmp_path: Path) -> None:
    (profile / ".claude.json").write_text("{broken", encoding="utf-8")
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"notes": NOTES}}), encoding="utf-8")
    result = runner.invoke(app, ["adopt", "--client", "cursor", "--mcp-json", str(config), "-o", str(tmp_path / "p.yaml")])
    assert result.exit_code == 0, result.output
    assert "were not checked" not in result.output and "Claude Code" not in result.output


@pytest.mark.usefixtures("profile")
def test_restore_works_for_the_project_file(project: Path, tmp_path: Path) -> None:
    original = (project / ".mcp.json").read_bytes()
    target = str(project / ".mcp.json")
    assert runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", target, "-o", str(tmp_path / "p.yaml")]).exit_code == 0
    result = runner.invoke(app, ["adopt", "--client", "claude-code", "--mcp-json", target, "--restore"])
    assert result.exit_code == 0, result.output
    assert json.loads((project / ".mcp.json").read_text(encoding="utf-8")) == json.loads(original)
