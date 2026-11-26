"""W9g: preparing the plugin's engine (`veilgate prepare`): uv is checked, a persistent environment is built from the bundled wheel, a failure leaves what worked before as it was.

Nothing here runs uv or a gateway: a fake runner stands in for uv (it creates the files `uv venv` would) and `report_build` is replaced by a table. The real thing is exercised
end to end by the development evidence (kept outside this repository)
"""

import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest
from _helpers.synthetic_secrets import API_KEY, SHORT_PASSWORD
from typer.testing import CliRunner

from veilgate import prepare as prepare_module
from veilgate.build_info import BuildInfo
from veilgate.cli import app
from veilgate.exceptions import ConfigError
from veilgate.prepare import (
    ENGINE_DIR,
    MARKER_FILE,
    UV_MISSING,
    bundled_wheel,
    engine_executable,
    manifest_version,
    plugin_data_dir,
    prepare_engine,
    prepared_problem,
    prune,
    read_prepared,
    sha256_file,
    venv_python,
    wheel_digest,
)

runner = CliRunner()
UV = "/fake/bin/uv"


@pytest.fixture(autouse=True)
def long_paths_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fake uv writes nothing deep, so the Windows path-limit check (#4) is kept out of the way; its own tests below call it directly."""
    monkeypatch.setattr(prepare_module, "long_paths_enabled", lambda: True)


def make_plugin(tmp_path: Path, body: bytes = b"x = 1" + chr(10).encode()) -> Path:
    root = tmp_path / "plugin"
    (root / "dist").mkdir(parents=True, exist_ok=True)
    (root / ".claude-plugin").mkdir(exist_ok=True)
    (root / ".claude-plugin" / "plugin.json").write_text(json.dumps({"version": "0.1.6"}), encoding="utf-8")
    with zipfile.ZipFile(root / "dist" / "veilgate-0.1.3-py3-none-any.whl", "w") as archive:
        archive.writestr("veilgate/__init__.py", body)
        archive.writestr("veilgate-0.1.3.dist-info/METADATA", "ignored")
    return root


class FakeUv:
    """Stands in for uv: `venv` creates the environment's files, `pip install` does nothing; either can be made to fail."""

    def __init__(self, fail_at: str | None = None, fail_text: str = "boom") -> None:
        self.calls: list[list[str]] = []
        self.fail_at, self.fail_text = fail_at, fail_text

    def __call__(self, argv: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        step = "pip" if argv[1] == "pip" else argv[1]
        if self.fail_at == step:
            return subprocess.CompletedProcess(argv, 2, "", self.fail_text)
        if step == "venv":
            env = Path(argv[-1])
            executable = engine_executable(env)
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"")
            venv_python(env).write_bytes(b"")
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def reports(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    """What `veilgate version` reports from the prepared environment: by default the code of the wheel under test."""
    state: dict[str, object] = {"digest": None, "build": "ok"}

    def fake_report(command: str, _prefix: object, _timeout: float) -> tuple[BuildInfo | None, str]:
        if state["build"] != "ok":
            return None, str(state["build"])
        digest = state["digest"] if state["digest"] is not None else state["wheel"]
        return BuildInfo(version="0.1.3", package_path=str(Path(command).parent), published=False, reason="venv", source_digest=str(digest)), ""

    monkeypatch.setattr(prepare_module, "report_build", fake_report)
    return state


def setup(tmp_path: Path, reports: dict[str, object]) -> tuple[Path, Path]:
    root = make_plugin(tmp_path)
    reports["wheel"] = wheel_digest(root / "dist" / "veilgate-0.1.3-py3-none-any.whl")
    return root, tmp_path / "data"


def test_the_data_directory_follows_the_documented_naming(tmp_path: Path) -> None:
    assert plugin_data_dir(tmp_path, "veilgate@veilgate-local") == tmp_path / "plugins" / "data" / "veilgate-veilgate-local"
    assert plugin_data_dir(tmp_path, "a.b@c d") == tmp_path / "plugins" / "data" / "a-b-c-d"


def test_without_uv_nothing_is_built_and_the_message_says_what_to_do(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    with pytest.raises(ConfigError) as error:
        prepare_engine(root, "0.1.6", data, None)
    assert str(error.value) == UV_MISSING and "https://docs.astral.sh/uv/" in UV_MISSING and "Nothing was changed" in UV_MISSING
    assert not data.exists()


def test_the_engine_is_built_into_the_data_directory_and_recorded(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    fake = FakeUv()
    result = prepare_engine(root, "0.1.6", data, UV, run=fake)
    wheel = root / "dist" / "veilgate-0.1.3-py3-none-any.whl"
    assert result.built and [call[1] for call in fake.calls] == ["venv", "pip"]
    assert fake.calls[1][-1] == str(wheel) and fake.calls[0][:2] == [UV, "venv"]
    assert "--compile-bytecode" in fake.calls[1]  # uv leaves no .pyc by default; the first start would compile them (9 to 12 s here)
    recorded = read_prepared(data)
    assert recorded is not None and recorded.wheel_sha256 == sha256_file(wheel) and recorded.code_digest == reports["wheel"] and recorded.plugin_version == "0.1.6"
    assert Path(recorded.executable).is_file() and (data / ENGINE_DIR) in Path(recorded.executable).parents
    assert prepared_problem(recorded, root) is None


def test_preparing_again_changes_nothing(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    prepare_engine(root, "0.1.6", data, UV, run=FakeUv())
    before = (data / ENGINE_DIR / MARKER_FILE).read_bytes()
    again = FakeUv()
    result = prepare_engine(root, "0.1.6", data, UV, run=again)
    assert not result.built and again.calls == [] and (data / ENGINE_DIR / MARKER_FILE).read_bytes() == before


def test_force_builds_a_new_environment_and_moves_the_record(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    first = prepare_engine(root, "0.1.6", data, UV, run=FakeUv())
    second = prepare_engine(root, "0.1.6", data, UV, force=True, run=FakeUv())
    assert second.built and second.prepared.env != first.prepared.env
    assert (data / ENGINE_DIR / first.prepared.env).is_dir()  # the one in use before is still there


@pytest.mark.parametrize("fail_at", ["venv", "pip"])
def test_a_failed_build_leaves_no_environment_and_the_old_record_untouched(fail_at: str, tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    prepare_engine(root, "0.1.6", data, UV, run=FakeUv())
    record = (data / ENGINE_DIR / MARKER_FILE).read_bytes()
    environments = sorted(p.name for p in (data / ENGINE_DIR).iterdir() if p.is_dir())
    with pytest.raises(ConfigError, match=rf"failed at 'uv {fail_at}.*package index.*Anything prepared before still works"):
        prepare_engine(root, "0.1.6", data, UV, force=True, run=FakeUv(fail_at=fail_at, fail_text="error: Failed to fetch https://pypi.org/simple/pydantic/"))
    assert (data / ENGINE_DIR / MARKER_FILE).read_bytes() == record
    assert sorted(p.name for p in (data / ENGINE_DIR).iterdir() if p.is_dir()) == environments


def test_the_failure_text_of_uv_is_shown_and_scrubbed(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    with pytest.raises(ConfigError) as error:
        prepare_engine(root, "0.1.6", data, UV, run=FakeUv(fail_at="pip", fail_text=f"no route to host api_key={SHORT_PASSWORD} Bearer {API_KEY}"))
    assert "no route to host" in str(error.value) and "hunter2" not in str(error.value) and "sk-live" not in str(error.value)


def test_an_environment_that_reports_other_code_is_not_accepted(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    reports["digest"] = "deadbeefdeadbeef"
    with pytest.raises(ConfigError, match="reports code deadbeefdeadbeef, not the bundled wheel's"):
        prepare_engine(root, "0.1.6", data, UV, run=FakeUv())
    assert read_prepared(data) is None and not [p for p in (data / ENGINE_DIR).iterdir() if p.is_dir()]


def test_an_environment_that_does_not_run_is_not_accepted(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    reports["build"] = "it exited with code 1"
    with pytest.raises(ConfigError, match="does not run"):
        prepare_engine(root, "0.1.6", data, UV, run=FakeUv())
    assert read_prepared(data) is None


def test_a_build_that_times_out_is_a_failure_with_the_old_record_kept(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)

    def slow(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(ConfigError, match="did not finish within"):
        prepare_engine(root, "0.1.6", data, UV, run=slow)
    assert read_prepared(data) is None


def test_a_plugin_update_needs_a_new_preparation_and_keeps_the_old_environment(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    old = prepare_engine(root, "0.1.6", data, UV, run=FakeUv())
    make_plugin(tmp_path, body=b"x = 2" + chr(10).encode())  # the update replaces the bundled wheel
    reports["wheel"] = wheel_digest(root / "dist" / "veilgate-0.1.3-py3-none-any.whl")
    assert "another version of this plugin" in str(prepared_problem(read_prepared(data), root))
    new = prepare_engine(root, "0.1.7", data, UV, run=FakeUv())
    assert new.built and new.prepared.wheel_sha256 != old.prepared.wheel_sha256 and prepared_problem(read_prepared(data), root) is None
    assert (data / ENGINE_DIR / old.prepared.env).is_dir()


def test_only_the_current_and_the_newest_older_environment_are_kept(tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    names = [prepare_engine(root, "0.1.6", data, UV, force=True, run=FakeUv()).prepared.env for _ in range(4)]
    remaining = sorted(p.name for p in (data / ENGINE_DIR).iterdir() if p.is_dir())
    assert remaining == sorted(names[-2:])


def test_pruning_ranks_environments_by_the_build_stamp_in_the_name_not_by_directory_mtime(tmp_path: Path) -> None:
    # T19: a directory's mtime changes when anything touches it (a scanner, an indexer, a later file); the name's stamp does not
    engine = tmp_path / ENGINE_DIR
    names = [f"0123456789abcdef-{1_000 + i}" for i in range(4)]
    for i, name in enumerate(names):
        (engine / name).mkdir(parents=True)
        os.utime(engine / name, (2_000_000_000 - 100 * i, 2_000_000_000 - 100 * i))  # the OLDEST build has the NEWEST mtime
    current = engine / "0123456789abcdef-9999"
    current.mkdir()
    removed = prune(tmp_path, current)
    assert sorted(p.name for p in engine.iterdir()) == sorted([names[-1], current.name]), "the newest older build is kept"
    assert sorted(removed) == sorted(names[:-1])


def test_pruning_never_fails_on_names_without_a_stamp(tmp_path: Path) -> None:
    engine = tmp_path / ENGINE_DIR
    for name in ("odd", "other-name", "0123456789abcdef-5"):
        (engine / name).mkdir(parents=True)
    current = engine / "0123456789abcdef-9"
    current.mkdir()
    prune(tmp_path, current)
    assert (engine / "0123456789abcdef-5").exists() and current.exists(), "the stamped build outranks unstamped directories"


@pytest.mark.parametrize("change", ["no record", "wheel changed", "wheel gone", "executable gone"])
def test_the_cheap_check_names_why_a_prepared_engine_cannot_be_used(change: str, tmp_path: Path, reports: dict[str, object]) -> None:
    root, data = setup(tmp_path, reports)
    recorded = prepare_engine(root, "0.1.6", data, UV, run=FakeUv()).prepared
    wheel = root / "dist" / recorded.wheel
    if change == "no record":
        assert "has not been prepared" in str(prepared_problem(None, root))
        return
    if change == "wheel changed":
        make_plugin(tmp_path, body=b"other")
        expected = "another version of this plugin"
    elif change == "wheel gone":
        wheel.unlink()
        expected = "is not in this plugin any more"
    else:
        Path(recorded.executable).unlink()
        expected = "executable is missing"
    assert expected in str(prepared_problem(recorded, root))


def test_the_bundled_wheel_must_be_exactly_one(tmp_path: Path) -> None:
    root = make_plugin(tmp_path)
    assert bundled_wheel(root).name == "veilgate-0.1.3-py3-none-any.whl"
    (root / "dist" / "veilgate-0.1.4-py3-none-any.whl").write_bytes(b"")
    with pytest.raises(ConfigError, match="exactly one veilgate wheel"):
        bundled_wheel(root)
    with pytest.raises(ConfigError, match="found 0"):
        bundled_wheel(tmp_path / "empty")


def test_the_manifest_version_is_read_or_unknown(tmp_path: Path) -> None:
    assert manifest_version(make_plugin(tmp_path)) == "0.1.6" and manifest_version(tmp_path / "none") == "unknown"


# ---- the command

def install_plugin_files(profile: Path, root: Path) -> None:
    """Claude Code's own files for an installed, enabled plugin whose files are in `root` (a local-directory marketplace, read in place)."""
    marketplace = root.parent / "marketplace"
    (marketplace / ".claude-plugin").mkdir(parents=True, exist_ok=True)
    (marketplace / ".claude-plugin" / "marketplace.json").write_text(json.dumps({"name": "veilgate-local", "plugins": [{"name": "veilgate", "source": "../plugin"}]}), encoding="utf-8")
    (profile / "plugins").mkdir(parents=True, exist_ok=True)
    (profile / "plugins" / "known_marketplaces.json").write_text(json.dumps({"veilgate-local": {"source": {"source": "directory"}, "installLocation": str(marketplace)}}), encoding="utf-8")
    (profile / "plugins" / "installed_plugins.json").write_text(json.dumps({"version": 2, "plugins": {"veilgate@veilgate-local": [{"scope": "user", "installPath": str(profile / "cache")}]}}), encoding="utf-8")
    (profile / "settings.json").write_text(json.dumps({"enabledPlugins": {"veilgate@veilgate-local": True}}), encoding="utf-8")


def test_the_command_says_when_uv_is_missing_and_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile = tmp_path / "profile"
    root = make_plugin(tmp_path)
    install_plugin_files(profile, root)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(profile))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("veilgate.cli.shutil.which", lambda _name: None)
    result = runner.invoke(app, ["prepare"])
    assert result.exit_code == 1 and "Checking uv: NOT FOUND" in result.output and "uv was not found on PATH" in result.output
    assert not (profile / "plugins" / "data").exists()


def test_the_command_reports_a_preparation_and_the_next_steps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reports: dict[str, object]) -> None:
    profile = tmp_path / "profile"
    root = make_plugin(tmp_path)
    reports["wheel"] = wheel_digest(root / "dist" / "veilgate-0.1.3-py3-none-any.whl")
    install_plugin_files(profile, root)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(profile))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("veilgate.cli.shutil.which", lambda _name: UV)
    monkeypatch.setattr(prepare_module, "_run", FakeUv())
    monkeypatch.setattr("veilgate.cli.prepare_engine", lambda *a, **k: prepare_engine(*a, run=FakeUv(), **k))
    result = runner.invoke(app, ["prepare"])
    assert result.exit_code == 0 and "SUCCESS | Prepared the engine for veilgate@veilgate-local" in result.output
    assert "without contacting the package index" in result.output and "handoff" in result.output
    again = runner.invoke(app, ["prepare"])
    assert again.exit_code == 0 and "Already prepared" in again.output
    from_setup = runner.invoke(app, ["prepare"], env={"VEILGATE_PLUGIN_SETUP": "1"})  # /veilgate:setup runs adopt and handoff itself
    assert from_setup.exit_code == 0 and "Already prepared" in from_setup.output and "handoff" not in from_setup.output


def test_the_command_refuses_when_the_plugin_is_not_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "empty-profile"))
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["prepare"])
    assert result.exit_code == 1 and "not installed and enabled" in result.output


def test_two_builds_in_the_same_millisecond_get_different_environments(tmp_path: Path, reports: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    """macOS runners finish a build (here a fake uv) within one millisecond: the second build used to pick the first one's folder and fail."""
    monkeypatch.setattr("veilgate.prepare.time.time_ns", lambda: 1_700_000_000_000_000_000)  # a clock that never advances
    root, data = setup(tmp_path, reports)
    names = [prepare_engine(root, "0.1.6", data, UV, force=True, run=FakeUv()).prepared.env for _ in range(3)]
    assert len(set(names)) == 3
    assert [int(n.rpartition("-")[2]) for n in names] == sorted(int(n.rpartition("-")[2]) for n in names), "later builds still sort as newer"


# ---- #4: the Windows path limit is checked before anything is built

def test_a_too_deep_engine_is_refused_on_windows_without_long_paths() -> None:
    deep = Path("C:/" + "p" * 140)
    problem = prepare_module.path_limit_problem(deep, windows=True, long_paths=False)
    assert problem is not None and "LongPathsEnabled" in problem and "CLAUDE_CONFIG_DIR" in problem and "Nothing was changed" in problem
    assert prepare_module.path_limit_problem(deep, windows=True, long_paths=True) is None
    assert prepare_module.path_limit_problem(deep, windows=False, long_paths=False) is None
    assert prepare_module.path_limit_problem(Path("C:/" + "p" * 100), windows=True, long_paths=False) is None


def test_the_refusal_comes_before_any_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = make_plugin(tmp_path)
    monkeypatch.setattr(prepare_module, "long_paths_enabled", lambda: False)
    monkeypatch.setattr(prepare_module.sys, "platform", "win32")
    data = tmp_path / ("d" * 150)
    uv = FakeUv()
    with pytest.raises(ConfigError, match="Windows limit"):
        prepare_engine(root, "0.1.10", data, UV, run=uv)
    assert not (data / "engine").exists()


def test_the_engine_directory_name_is_short(tmp_path: Path, reports: dict[str, object]) -> None:
    root = make_plugin(tmp_path)
    reports["wheel"] = wheel_digest(root / "dist" / "veilgate-0.1.3-py3-none-any.whl")
    result = prepare_engine(root, "0.1.10", tmp_path / "data", UV, run=FakeUv())
    sha, _, stamp = result.prepared.env.partition("-")
    assert len(sha) == 8 and stamp.isdigit()
