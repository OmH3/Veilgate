"""W9e: the portable release-candidate plugin: its scripts (shared state scan, guard, SessionStart notice) and its builder helpers.

The scripts are standard-library files outside the package (`plugin/veilgate/scripts`), loaded from their path. Nothing here runs uv, uvx or a gateway: the guard's
launcher is a tiny Python command, and the builder's `uv build` step is not called (its pure helpers are). Synthetic projects in tmp_path; the real Claude Code
profile is never read (CLAUDE_CONFIG_DIR points at tmp_path).
"""

import hashlib
import importlib.util
import io
import json
import os
import sys
import tomllib
import zipfile
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner

from veilgate.build_info import digest_files, package_digest
from veilgate.cli import app

PLUGIN = Path(__file__).resolve().parents[2] / "plugin"
SCRIPTS = PLUGIN / "veilgate" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import _state  # noqa: E402, I001
import gateway_guard  # noqa: E402, I001
import setup_project  # noqa: E402, I001
import status_notice  # noqa: E402, I001

runner = CliRunner()
NOTES = {"command": "python", "args": ["notes.py"]}


def load_builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_release", PLUGIN / "build_release.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build_release = load_builder()


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "proj"
    directory.mkdir()
    profile = tmp_path / "profile"
    profile.mkdir()
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(directory))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(profile))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    return directory


def with_policy(project: Path) -> None:
    (project / "policy.yaml").write_text("version: '1'\n", encoding="utf-8")


def mcp(project: Path, servers: dict[str, object]) -> None:
    write_json(project / ".mcp.json", {"mcpServers": servers})


def guard_log(tmp_path: Path) -> str:
    path = tmp_path / "data" / "guard.log"
    return path.read_text(encoding="utf-8") if path.exists() else ""


FAKE_LAUNCHER = [sys.executable, "-c", "import sys; sys.exit(0)"]  # the guard appends `run --config <policy>`, which the command ignores


# ---- the shared scan

def test_the_scan_lists_the_gateway_and_every_direct_server_by_scope(project: Path, tmp_path: Path) -> None:
    mcp(project, {"VeilGate": NOTES, "a": NOTES})
    write_json(tmp_path / "profile" / ".claude.json", {"mcpServers": {"u": NOTES}, "projects": {project.resolve().as_posix(): {"mcpServers": {"l": NOTES}}, "C:/other": {"mcpServers": {"x": NOTES}}}})
    found = _state.scan_project(project)
    assert found.registrations == ["the project's .mcp.json"]
    assert found.direct == ["a (project's .mcp.json)", "u (user scope of Claude Code)", "l (local scope of Claude Code)"]
    assert found.note is None


def test_an_unreadable_state_file_is_a_note_and_not_silence(project: Path, tmp_path: Path) -> None:
    (tmp_path / "profile" / ".claude.json").write_text("{", encoding="utf-8")
    assert "could not read" in (_state.scan_project(project).note or "")


def test_the_project_comes_from_the_exported_variable_or_the_working_directory(project: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert _state.project_dir() == (project, "CLAUDE_PROJECT_DIR")
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    monkeypatch.chdir(tmp_path)
    assert _state.project_dir() == (tmp_path, "the working directory")


def test_the_plugin_version_is_read_from_the_manifest() -> None:
    manifest = json.loads((PLUGIN / "veilgate" / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert _state.plugin_version() == manifest["version"]


# ---- the guard

@pytest.mark.usefixtures("project")
def test_no_policy_means_no_gateway(tmp_path: Path) -> None:
    assert gateway_guard.main(["--", *FAKE_LAUNCHER]) == gateway_guard.EXIT_NO_POLICY
    assert "REFUSED no-policy" in guard_log(tmp_path)


def talk(*messages: object) -> list[dict[str, object]]:
    """Run the setup notice over in-memory stdio and return its replies."""
    stdin = io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" if not isinstance(m, bytes) else m for m in messages))
    stdout = io.BytesIO()
    gateway_guard.serve_notice("there is no policy.yaml in /p.", stdin, stdout)
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def test_without_a_policy_the_guard_serves_a_setup_notice_instead_of_failing() -> None:
    init, notified, listed, called = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}, {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "veilgate_status", "arguments": {}}}
    replies = talk(init, notified, listed, called)
    assert [r["id"] for r in replies] == [1, 2, 3]  # the notification gets no reply
    assert replies[0]["result"]["protocolVersion"] == "2025-03-26" and replies[0]["result"]["serverInfo"]["name"] == "veilgate"
    tools = replies[1]["result"]["tools"]
    assert [t["name"] for t in tools] == ["veilgate_status"] and "NOT protecting" in tools[0]["description"]
    text = replies[2]["result"]["content"][0]["text"]
    assert "/veilgate:setup" in text and "no policy.yaml" in text and "adopt" not in text


def test_the_setup_notice_answers_unknown_calls_and_bad_lines_with_errors() -> None:
    replies = talk({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "crm_get_customer"}}, {"jsonrpc": "2.0", "id": 2, "method": "nope"}, {"jsonrpc": "2.0", "id": 3, "method": "ping"}, b"not json\n")
    assert replies[0]["error"]["code"] == -32602 and replies[1]["error"]["code"] == -32601 and replies[2]["result"] == {} and replies[3]["error"]["code"] == -32700


@pytest.mark.usefixtures("project")
def test_the_no_policy_refusal_names_the_setup_command(tmp_path: Path) -> None:
    gateway_guard.main([])
    log = guard_log(tmp_path)
    assert "/veilgate:setup" in log and "veilgate adopt" not in log and "setup notice" in log


def test_an_existing_registration_means_no_second_gateway(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    mcp(project, {"veilgate": NOTES})
    assert gateway_guard.main(["--", *FAKE_LAUNCHER]) == gateway_guard.EXIT_DUPLICATE
    assert "REFUSED duplicate" in guard_log(tmp_path) and "START" not in guard_log(tmp_path)


def test_a_clean_project_starts_the_gateway_with_no_warning(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    assert gateway_guard.main(["--", *FAKE_LAUNCHER]) == 0
    log = guard_log(tmp_path)
    assert f"START | version={_state.plugin_version()}" in log and "WARNING UNPROTECTED" not in log


def test_starting_without_a_hand_off_warns_that_direct_servers_stay_outside_veilgate_and_still_starts(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with_policy(project)
    mcp(project, {"credential": NOTES, "mail": NOTES})  # a policy exists, nothing was handed off: the originals are still direct
    assert gateway_guard.main(["--", *FAKE_LAUNCHER]) == 0
    log = guard_log(tmp_path)
    assert "WARNING UNPROTECTED" in log and "credential (project's .mcp.json), mail (project's .mcp.json)" in log and "START" in log
    assert log.index("WARNING UNPROTECTED") < log.index("START")
    assert "WARNING UNPROTECTED" in capsys.readouterr().err


def test_direct_servers_in_the_user_scope_are_reported_too(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    write_json(tmp_path / "profile" / ".claude.json", {"mcpServers": {"hosted": NOTES}})
    gateway_guard.main(["--", *FAKE_LAUNCHER])
    assert "hosted (user scope of Claude Code)" in guard_log(tmp_path)


def fake_engine(path: Path, exit_code: int = 0) -> Path:
    """A stand-in for the prepared engine's `veilgate` executable: it ignores its arguments, adds a line to `launches.txt` beside itself (one per launch) and exits with `exit_code`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        path = path.with_suffix(".bat")
        path.write_text('@echo x>>"%~dp0launches.txt"' + chr(13) + chr(10) + f"@exit /b {exit_code}" + chr(13) + chr(10), encoding="utf-8")
    else:
        path.write_text(f"#!/bin/sh{chr(10)}" + 'echo x >> "$(dirname "$0")/launches.txt"' + f"{chr(10)}exit {exit_code}{chr(10)}", encoding="utf-8")
        path.chmod(0o755)
    return path


def launches(engine: object) -> int:
    """How many times the fake engine was actually started."""
    record = Path(str(engine)).parent / "launches.txt"
    return len(record.read_text(encoding="utf-8").split()) if record.exists() else 0


@pytest.fixture
def prepared(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    """A plugin root with a bundled wheel and an engine prepared for it, in the plugin's data directory (what `veilgate prepare` leaves)."""
    root = tmp_path / "plugin_root"
    (root / "dist").mkdir(parents=True)
    wheel = root / "dist" / "veilgate-0.1.3-py3-none-any.whl"
    wheel.write_bytes(b"wheel bytes")
    monkeypatch.setattr(gateway_guard, "PLUGIN_ROOT", root)
    engine = fake_engine(tmp_path / "data" / "engine" / "env-1" / "Scripts" / "veilgate")
    record = {"wheel": wheel.name, "wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(), "executable": str(engine)}
    write_json(tmp_path / "data" / "engine" / "prepared.json", record)
    with_policy(project)
    return {"root": root, "wheel": wheel, "engine": engine, "record": record}


def count_starts(tmp_path: Path) -> int:
    return guard_log(tmp_path).count(" START |")


def test_a_prepared_engine_is_started_without_naming_a_launcher_and_once(tmp_path: Path, prepared: dict[str, object]) -> None:
    assert gateway_guard.main([]) == 0
    log = guard_log(tmp_path)
    assert count_starts(tmp_path) == 1 and launches(prepared["engine"]) == 1 and "prepared engine" in log and str(prepared["engine"]) in log


def test_without_a_plugin_data_directory_there_is_no_prepared_engine(project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    with_policy(project)
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    assert gateway_guard.main([]) == gateway_guard.EXIT_NOT_PREPARED
    assert "did not give the plugin a data directory" in capsys.readouterr().err


@pytest.mark.usefixtures("prepared")
def test_the_separator_alone_also_means_the_prepared_engine(tmp_path: Path) -> None:
    assert gateway_guard.main(["--"]) == 0 and count_starts(tmp_path) == 1


def test_an_engine_that_was_never_prepared_is_refused_and_nothing_is_started(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    assert gateway_guard.main([]) == gateway_guard.EXIT_NOT_PREPARED
    log = guard_log(tmp_path)
    assert "REFUSED not-prepared" in log and "has not been prepared" in log and "veilgate prepare" in log and count_starts(tmp_path) == 0


@pytest.mark.parametrize("change", ["wheel changed", "wheel gone", "executable gone", "executable outside the data directory", "record unreadable"])
def test_a_prepared_engine_that_no_longer_fits_is_refused_with_the_reason(change: str, tmp_path: Path, prepared: dict[str, object]) -> None:
    record_path = tmp_path / "data" / "engine" / "prepared.json"
    if change == "wheel changed":
        Path(str(prepared["wheel"])).write_bytes(b"another version")
        reason = "prepared for another version of this plugin"
    elif change == "wheel gone":
        Path(str(prepared["wheel"])).unlink()
        reason = "is not in this plugin any more"
    elif change == "executable gone":
        Path(str(prepared["engine"])).unlink()
        reason = "executable is missing"
    elif change == "executable outside the data directory":
        outside = fake_engine(tmp_path / "elsewhere" / "veilgate")
        write_json(record_path, {**prepared["record"], "executable": str(outside)})  # type: ignore[dict-item]
        reason = "outside the plugin's data directory"
    else:
        record_path.write_text("{", encoding="utf-8")
        reason = "has not been prepared"
    assert gateway_guard.main([]) == gateway_guard.EXIT_NOT_PREPARED
    assert reason in guard_log(tmp_path) and count_starts(tmp_path) == 0


def test_a_prepared_engine_that_fails_is_launched_once_and_never_retried(tmp_path: Path, prepared: dict[str, object]) -> None:
    engine = fake_engine(Path(str(prepared["engine"])).with_suffix(""), exit_code=7)
    assert gateway_guard.main([]) == 7
    log = guard_log(tmp_path)
    assert launches(engine) == 1  # the engine itself was started once, not only logged once
    assert count_starts(tmp_path) == 1 and "FAILED launcher-exited" in log and "exited with code 7" in log and "No retry is made" in log and "veilgate prepare --force" in log


def test_a_prepared_engine_that_cannot_be_started_says_to_prepare_again(tmp_path: Path, prepared: dict[str, object]) -> None:
    broken = tmp_path / "data" / "engine" / "env-1" / "Scripts" / "broken"
    broken.write_bytes(b"not an executable")
    write_json(tmp_path / "data" / "engine" / "prepared.json", {**prepared["record"], "executable": str(broken)})  # type: ignore[dict-item]
    assert gateway_guard.main([]) == gateway_guard.EXIT_LAUNCHER
    assert "FAILED launcher-not-started" in guard_log(tmp_path) and "veilgate prepare --force" in guard_log(tmp_path)


def test_the_duplicate_check_comes_before_the_engine_check(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    mcp(project, {"veilgate": NOTES})
    assert gateway_guard.main([]) == gateway_guard.EXIT_DUPLICATE and "not-prepared" not in guard_log(tmp_path)


def test_a_launcher_that_cannot_be_started_is_logged_with_the_likely_cause(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    assert gateway_guard.main(["--", str(tmp_path / "no-such-uvx")]) == gateway_guard.EXIT_LAUNCHER
    log = guard_log(tmp_path)
    assert "FAILED launcher-not-started" in log and "needs uv and uvx on PATH" in log


def test_a_named_launcher_that_exits_non_zero_is_logged_with_its_code_and_the_index_hint(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    assert gateway_guard.main(["--", sys.executable, "-c", "import sys; sys.exit(7)"]) == 7
    log = guard_log(tmp_path)
    assert "FAILED launcher-exited" in log and "exited with code 7" in log and "package index unreachable" in log


def test_a_launcher_that_exits_cleanly_is_not_reported_as_a_failure(project: Path, tmp_path: Path) -> None:
    with_policy(project)
    assert gateway_guard.main(["--", *FAKE_LAUNCHER]) == 0
    assert "FAILED" not in guard_log(tmp_path)


def test_the_launcher_is_found_whether_or_not_the_separator_survives_the_process_that_starts_the_guard(project: Path) -> None:
    with_policy(project)
    assert gateway_guard.main(FAKE_LAUNCHER) == 0  # no separator
    assert gateway_guard.main(["--", *FAKE_LAUNCHER]) == 0


# ---- the SessionStart notice

@pytest.mark.usefixtures("prepared")
def test_nothing_is_said_when_no_server_runs_outside_veilgate(project: Path) -> None:
    with_policy(project)
    assert status_notice.message(project) is None
    mcp(project, {"veilgate": NOTES})
    assert status_notice.message(project) is None


def test_without_a_policy_it_says_nothing_is_protected(project: Path) -> None:
    mcp(project, {"a": NOTES})
    text = status_notice.message(project)
    assert text is not None and "run OUTSIDE Veilgate" in text and "NOTHING in this project is protected" in text and "veilgate adopt" in text


def test_the_plugin_starting_without_a_hand_off_is_called_out(project: Path) -> None:
    with_policy(project)
    mcp(project, {"credential": NOTES})
    text = status_notice.message(project)
    assert text is not None and "The plugin starts the gateway" in text and "reachable twice, once without protection" in text and "veilgate handoff --dry-run" in text


def test_with_a_project_entry_it_says_the_plugin_is_idle_and_the_rest_is_still_direct(project: Path) -> None:
    with_policy(project)
    mcp(project, {"veilgate": NOTES, "left-direct": NOTES})
    text = status_notice.message(project)
    assert text is not None and "the plugin stays idle" in text and "left-direct" in text


def test_the_notice_names_what_it_cannot_scan_and_truncates_a_long_list(project: Path) -> None:
    with_policy(project)
    mcp(project, {f"s{i}": NOTES for i in range(14)})
    text = status_notice.message(project)
    assert text is not None and "and 4 more" in text and "managed servers, servers from other plugins, claude.ai connectors" in text


def test_the_hook_prints_one_json_object_for_the_user_and_for_claude(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with_policy(project)
    mcp(project, {"a": NOTES})
    assert status_notice.main() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["systemMessage"] == out["hookSpecificOutput"]["additionalContext"] and out["hookSpecificOutput"]["hookEventName"] == "SessionStart"


@pytest.mark.usefixtures("prepared")
def test_the_hook_prints_nothing_when_everything_is_behind_the_gateway(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with_policy(project)
    assert status_notice.main() == 0 and capsys.readouterr().out == ""


def test_an_unprepared_engine_is_called_out_with_the_setup_command(project: Path) -> None:
    with_policy(project)
    text = status_notice.message(project)
    assert text is not None and "cannot start" in text and "has not been prepared" in text and "/veilgate:setup" in text


def test_every_unprotected_notice_points_to_the_setup_command(project: Path) -> None:
    mcp(project, {"a": NOTES})
    assert "/veilgate:setup" in (status_notice.message(project) or "")
    with_policy(project)
    assert "/veilgate:setup" in (status_notice.message(project) or "")
    mcp(project, {"veilgate": NOTES, "a": NOTES})
    assert "/veilgate:setup" in (status_notice.message(project) or "")


# ---- /veilgate:setup (setup_project.py)

class Steps:
    """Records the steps setup_project would run, and applies what adopt and handoff do to .mcp.json (the real commands are covered by their own tests)."""

    def __init__(self, project: Path, ok: bool = True, prepare_makes: dict[str, object] | None = None, data: Path | None = None) -> None:
        self.project, self.ok, self.prepare_makes, self.data = project, ok, prepare_makes, data
        self.argv: list[list[str]] = []

    def __call__(self, _label: str, argv: list[str], _cwd: Path) -> bool:
        self.argv.append(argv)
        if "prepare" in argv and self.prepare_makes is not None and self.data is not None:
            write_json(self.data / "engine" / "prepared.json", self.prepare_makes)
        if self.ok and "adopt" in argv and "--dry-run" not in argv:
            with_policy(self.project)
            mcp(self.project, {"veilgate": NOTES})
        if self.ok and "handoff" in argv and "--dry-run" not in argv:
            mcp(self.project, {})
        return self.ok

    def commands(self) -> list[str]:
        return [" ".join(a[1:3]) + (" --dry-run" if "--dry-run" in a[3:] else "") for a in self.argv]


@pytest.fixture
def setup_mod(prepared: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.setattr(setup_project, "PLUGIN_ROOT", prepared["root"])
    monkeypatch.setattr(setup_project.shutil, "which", lambda name: f"/fake/{name}")
    return setup_project


def test_check_only_reports_the_plan_and_writes_nothing(project: Path, setup_mod: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "policy.yaml").unlink()
    mcp(project, {"crm": NOTES, "mail": NOTES})
    before = (project / ".mcp.json").read_text(encoding="utf-8")
    steps = Steps(project)
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["check"]) == 0
    out = capsys.readouterr().out
    assert steps.commands() == ["adopt --client --dry-run"] and "crm, mail" in out and "READY" in out
    assert (project / ".mcp.json").read_text(encoding="utf-8") == before and not (project / "policy.yaml").exists()


def test_apply_adopts_then_hands_off_with_the_prepared_engine(project: Path, setup_mod: ModuleType, prepared: dict[str, object], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "policy.yaml").unlink()
    mcp(project, {"crm": NOTES})
    steps = Steps(project)
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["apply"]) == 0
    assert steps.commands() == ["adopt --client", "handoff --mcp-json"] and all(a[0] == str(prepared["engine"]) for a in steps.argv)
    assert "--mcp-json" in steps.argv[0] and str(project / ".mcp.json") in steps.argv[0] and "DONE" in capsys.readouterr().out


def test_an_adopted_project_is_only_handed_off(project: Path, setup_mod: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    mcp(project, {"veilgate": NOTES})
    steps = Steps(project)
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["check"]) == 0 and steps.commands() == ["handoff --dry-run"]
    assert setup_mod.main(["apply"]) == 0 and steps.commands()[-1] == "handoff --mcp-json"


def test_a_project_already_served_by_the_plugin_needs_nothing(project: Path, setup_mod: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    steps = Steps(project)
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["check"]) == 0 and steps.argv == [] and "ALREADY SET UP" in capsys.readouterr().out


def test_servers_outside_the_project_file_are_named_as_unprotected(project: Path, setup_mod: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    write_json(tmp_path / "profile" / ".claude.json", {"mcpServers": {"hosted": NOTES}})
    monkeypatch.setattr(setup_mod, "run", Steps(project))
    setup_mod.main(["check"])
    assert "WARNING UNPROTECTED" in capsys.readouterr().out


def test_a_failed_step_stops_the_setup(project: Path, setup_mod: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    (project / "policy.yaml").unlink()
    mcp(project, {"crm": NOTES})
    steps = Steps(project, ok=False)
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["apply"]) == 1 and steps.commands() == ["adopt --client"]


def test_an_unprepared_engine_is_prepared_from_the_bundled_wheel(project: Path, setup_mod: ModuleType, prepared: dict[str, object], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = tmp_path / "data" / "engine" / "prepared.json"
    saved = json.loads(record.read_text(encoding="utf-8"))
    record.unlink()
    steps = Steps(project, prepare_makes=saved, data=tmp_path / "data")
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["check"]) == 0
    assert steps.argv[0] == ["/fake/uv", "tool", "run", "--from", str(prepared["wheel"]), "veilgate", "prepare"]


def test_a_preparation_that_leaves_no_fitting_engine_fails(project: Path, setup_mod: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "data" / "engine" / "prepared.json").unlink()
    monkeypatch.setattr(setup_mod, "run", Steps(project))
    assert setup_mod.main(["check"]) == 1 and "no prepared engine fits" in capsys.readouterr().out


def test_without_uv_nothing_runs(project: Path, setup_mod: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(setup_mod.shutil, "which", lambda _name: None)
    steps = Steps(project)
    monkeypatch.setattr(setup_mod, "run", steps)
    assert setup_mod.main(["apply"]) == 1 and steps.argv == [] and "uv is not on PATH" in capsys.readouterr().out


def test_the_engine_is_found_in_the_profile_when_no_data_directory_is_exported(setup_mod: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile_data = tmp_path / "profile" / "plugins" / "data" / "veilgate-veilgate-local"
    profile_data.parent.mkdir(parents=True)
    (tmp_path / "data").rename(profile_data)
    record = json.loads((profile_data / "engine" / "prepared.json").read_text(encoding="utf-8"))
    record["executable"] = str(profile_data / Path(str(record["executable"])).relative_to(tmp_path / "data"))
    write_json(profile_data / "engine" / "prepared.json", record)
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    engine, why = setup_mod.find_engine()
    assert engine == record["executable"], why
    assert "CLAUDE_PLUGIN_DATA" not in os.environ


def test_each_step_tells_the_engine_it_is_run_by_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}
    monkeypatch.setattr(setup_project.subprocess, "call", lambda _argv, **kw: seen.update(kw) or 0)
    assert setup_project.run("step", ["engine", "adopt"], tmp_path)
    assert isinstance(seen["env"], dict) and seen["env"]["VEILGATE_PLUGIN_SETUP"] == "1" and seen["stdin"] == setup_project.subprocess.DEVNULL


def test_the_setup_command_runs_check_before_apply_through_the_plugin_root() -> None:
    text = (PLUGIN / "veilgate" / "commands" / "setup.md").read_text(encoding="utf-8")
    check = text.index('"${CLAUDE_PLUGIN_ROOT}/scripts/setup_project.py" check')
    assert check < text.index('"${CLAUDE_PLUGIN_ROOT}/scripts/setup_project.py" apply') and "allowed-tools:" in text and "Ask the user" in text


# ---- the builder's helpers

def test_the_plugin_server_names_only_uv_and_the_plugin_root_and_never_the_package_index() -> None:
    config = build_release.mcp_config()["mcpServers"]["veilgate"]
    assert config["command"] == "uv" and not Path(config["command"]).is_absolute()
    # the guard runs offline and names no launcher: it starts the engine that `veilgate prepare` built, so a start needs neither resolution nor an index
    assert config["args"] == ["run", "--no-project", "--offline", "--quiet", "${CLAUDE_PLUGIN_ROOT}/scripts/gateway_guard.py"]


def test_the_shipped_hook_and_manifest_are_portable_and_the_template_has_no_server_file() -> None:
    hooks = json.loads((PLUGIN / "veilgate" / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    handler = hooks["hooks"]["SessionStart"][0]["hooks"][0]
    assert handler["command"] == "uv" and "--offline" in handler["args"] and handler["args"][-1] == "${CLAUDE_PLUGIN_ROOT}/scripts/status_notice.py"
    assert not (PLUGIN / "veilgate" / ".mcp.json").exists()  # generated by a builder, never stored


def test_the_portability_scan_passes_a_clean_package_and_finds_a_planted_machine_path(tmp_path: Path) -> None:
    plugin = tmp_path / "plugins" / "veilgate"
    plugin.mkdir(parents=True)
    write_json(plugin / ".mcp.json", build_release.mcp_config())
    (plugin / "README.md").write_text("Run `uvx --from <plugin directory>/dist/x.whl veilgate adopt` at https://docs.astral.sh/uv/\n", encoding="utf-8")
    assert build_release.scan_portability(tmp_path, ["alice-build-machine"]) == []
    (plugin / "notes.md").write_text("built in C:\\Users\\alice\\work\n", encoding="utf-8")
    (plugin / "other.json").write_text('{"p": "/home/alice-build-machine/x"}', encoding="utf-8")
    found = build_release.scan_portability(tmp_path, ["alice-build-machine"])
    assert any("notes.md: contains an absolute path" in f for f in found) and any("other.json: contains the build machine's" in f for f in found)


def test_the_portability_scan_rejects_an_absolute_launcher_command(tmp_path: Path) -> None:
    plugin = tmp_path / "plugins" / "veilgate"
    plugin.mkdir(parents=True)
    write_json(plugin / ".mcp.json", {"mcpServers": {"veilgate": {"command": str(tmp_path / "uv.exe"), "args": []}}})
    assert any("the command is an absolute path" in f for f in build_release.scan_portability(tmp_path, []))


def test_the_scan_looks_inside_the_wheel_for_the_build_machine_only(tmp_path: Path) -> None:
    plugin = tmp_path / "plugins" / "veilgate"
    (plugin / "dist").mkdir(parents=True)
    write_json(plugin / ".mcp.json", build_release.mcp_config())
    with zipfile.ZipFile(plugin / "dist" / "w.whl", "w") as archive:
        archive.writestr("veilgate/a.py", "# an example path such as C:/temp is fine here\n")
        archive.writestr("veilgate/b.py", "ROOT = '/home/alice-build-machine/src'\n")
    found = build_release.scan_portability(tmp_path, ["alice-build-machine"])
    assert found == ["plugins/veilgate/dist/w.whl!veilgate/b.py: contains the build machine's 'alice-build-machine'"]


def test_the_wheel_digest_equals_the_package_digest_of_the_same_files(tmp_path: Path) -> None:
    package = tmp_path / "veilgate"
    (package / "sub").mkdir(parents=True)
    (package / "__init__.py").write_bytes(b"x = 1\n")  # bytes: write_text would turn the newline into CRLF on Windows
    (package / "sub" / "m.py").write_bytes(b"y = 2\n")
    (package / "__pycache__").mkdir()
    (package / "__pycache__" / "m.pyc").write_bytes(b"cache")
    wheel = tmp_path / "w.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("veilgate/sub/m.py", "y = 2\n")
        archive.writestr("veilgate/__init__.py", "x = 1\n")
        archive.writestr("veilgate-0.1.3.dist-info/METADATA", "ignored")
    assert build_release.wheel_digest(wheel) == package_digest(package)


def test_the_digest_follows_the_files_not_their_order_or_place() -> None:
    assert digest_files([("a", b"1"), ("b", b"2")]) == digest_files([("b", b"2"), ("a", b"1")])
    assert digest_files([("a", b"1")]) != digest_files([("a", b"2")]) != digest_files([("c", b"2")])


def test_the_version_command_reports_the_code_digest() -> None:
    import veilgate

    result = runner.invoke(app, ["version"])
    reported = json.loads(result.output.strip().splitlines()[-1])
    assert result.exit_code == 0 and reported["source_digest"] == package_digest(Path(veilgate.__file__).resolve().parent)


# ── two version numbers: the engine's and the plugin's ────────────────────────────────────────────────────────────────────────────
# The engine (the `veilgate` wheel, pyproject.toml) and the plugin (plugin.json) are released separately. The plugin number names the package a user installs
# and keys what `veilgate prepare` built; the engine number is the wheel's. They are NOT required to be equal, so engine code may change without a new
# engine number: what ties a plugin to its engine is the wheel's CODE DIGEST, which the builder checks against the working tree.
def test_the_engine_version_is_the_one_the_code_reports() -> None:
    import veilgate

    pyproject = tomllib.loads((PLUGIN.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == veilgate.__version__


def test_the_plugin_has_its_own_semantic_version_and_names_its_artifacts_by_it() -> None:
    manifest = json.loads((PLUGIN / "veilgate" / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert len(manifest["version"].split(".")) == 3 and all(part.isdigit() for part in manifest["version"].split("."))
    assert _state.plugin_version() == manifest["version"]


def _wheel_of_the_tree(path: Path, *, tamper: bool = False) -> Path:
    source = PLUGIN.parent / "src" / "veilgate"
    with zipfile.ZipFile(path, "w") as archive:
        for file in sorted(source.rglob("*")):
            if file.is_file() and "__pycache__" not in file.parts:
                data = file.read_bytes()
                archive.writestr("veilgate/" + file.relative_to(source).as_posix(), data + (b"\n# tampered" if tamper and file.name == "adopt.py" else b""))
    return path


def test_a_wheel_built_from_the_tree_has_the_trees_code_digest(tmp_path: Path) -> None:
    wheel = _wheel_of_the_tree(tmp_path / "veilgate-0-py3-none-any.whl")
    assert build_release.wheel_digest(wheel) == package_digest(PLUGIN.parent / "src" / "veilgate")


def test_the_builder_refuses_a_wheel_whose_code_is_not_the_trees(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(build_release, "build_wheel", lambda scratch: _wheel_of_the_tree(scratch / "veilgate-0-py3-none-any.whl", tamper=True))
    from veilgate.exceptions import ConfigError

    with pytest.raises(ConfigError, match="is not the working tree's"):
        build_release.build(tmp_path)
    assert not list(tmp_path.glob("veilgate-marketplace-*")), "nothing is written for a wheel that does not match"
