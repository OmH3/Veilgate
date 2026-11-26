"""W6: the client entry `adopt` writes runs the intended build (never the published release of the same version number), is prepared and
verified before anything is written, and a failed setup leaves the client config and policy untouched.

Fake launchers are small Python scripts that answer `version`; the real executable is exercised by the development evidence (kept outside this repository)
"""

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from _helpers.synthetic_secrets import API_KEY, SHORT_PASSWORD
from typer.testing import CliRunner

import veilgate
from veilgate.build_info import BuildInfo, build_info
from veilgate.cli import app
from veilgate.exceptions import ConfigError
from veilgate.launcher import Launcher, report_build, resolve_launcher, verify_launcher

runner = CliRunner()
HERE = str(Path(veilgate.__file__).resolve().parent)
VERSION = veilgate.__version__
LOCAL = BuildInfo(version=VERSION, package_path=HERE, published=False, reason="installed from a local file or directory, not from an index")
PUBLISHED = BuildInfo(version="9.9.9", package_path="/somewhere/uv-cache/veilgate", published=True, reason="installed from an index")

SCRIPT = """
import sys, time
IDENT = {identity!r}
if sys.argv[1:] != ["version"]:
    sys.exit(9)
mode = {mode!r}
if mode == "slow":
    time.sleep(30)
if mode == "fail":
    sys.stderr.write({leak!r})
    sys.exit(3)
if mode == "junk":
    print("this is not json")
    sys.exit(0)
print(IDENT)
"""


def fake_launcher(tmp_path: Path, build: BuildInfo, *, kind: str = "local", mode: str = "ok", reports: dict[str, object] | None = None) -> Launcher:
    identity = reports if reports is not None else {"version": build.version, "package_path": build.package_path, "published": build.published, "reason": build.reason}
    script = tmp_path / f"fake_veilgate_{mode}.py"
    script.write_text(SCRIPT.replace("{leak!r}", repr(f"boom api_key={SHORT_PASSWORD} Bearer {API_KEY}")).replace("{mode!r}", repr(mode)).replace("{identity!r}", repr(json.dumps(identity))), encoding="utf-8")
    return Launcher(kind=kind, command=sys.executable, prefix=[str(script)], build=build, warnings=["fake warning: a local build"] if kind == "local" else [])  # type: ignore[arg-type]


# ── which build is running ────────────────────────────────────────────────────
class FakeDistribution:
    def __init__(self, version: str, where: Path, direct_url: str | None = None) -> None:
        self.version = version
        self.where = where
        self.direct_url = direct_url

    def locate_file(self, path: str) -> Path:
        return self.where / path

    def read_text(self, name: str) -> str | None:
        return self.direct_url if name == "direct_url.json" else None


def with_distribution(monkeypatch: pytest.MonkeyPatch, dist: Any) -> BuildInfo:
    def distribution(_name: str) -> Any:
        if dist is None:
            raise __import__("importlib.metadata").metadata.PackageNotFoundError
        return dist

    monkeypatch.setattr("veilgate.build_info.importlib.metadata.distribution", distribution)
    return build_info()


def test_the_real_environment_reports_this_code() -> None:
    info = build_info()
    assert info.version == VERSION and Path(info.package_path).resolve() == Path(HERE).resolve()


def test_a_regular_index_install_of_this_code_counts_as_published(monkeypatch: pytest.MonkeyPatch) -> None:
    info = with_distribution(monkeypatch, FakeDistribution(VERSION, Path(HERE).parent))
    assert info.published is True and info.reason == "installed from an index"


@pytest.mark.parametrize(
    ("dist", "why"),
    [
        (None, "not installed as a package"),
        (FakeDistribution(VERSION, Path("/elsewhere/site-packages")), "is not the installed distribution"),
        (FakeDistribution("0.0.1", Path(HERE).parent), "installed metadata says 0.0.1"),
        (FakeDistribution(VERSION, Path(HERE).parent, '{"url": "file:///x", "dir_info": {"editable": true}}'), "not from an index"),
    ],
)
def test_anything_else_is_not_a_published_release(monkeypatch: pytest.MonkeyPatch, dist: Any, why: str) -> None:
    info = with_distribution(monkeypatch, dist)
    assert info.published is False and why in info.reason


def test_the_version_command_prints_the_identity_as_json() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output.strip().splitlines()[-1])
    assert data["version"] == VERSION and set(data) == {"version", "package_path", "published", "reason", "source_digest"} and len(data["source_digest"]) == 16


# ── which launcher is chosen ──────────────────────────────────────────────────
def test_a_published_release_is_started_pinned_through_uvx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("veilgate.launcher.shutil.which", lambda name: "/usr/bin/uvx" if name == "uvx" else None)
    launcher = resolve_launcher(PUBLISHED)
    assert launcher.kind == "uvx" and launcher.command == "/usr/bin/uvx"
    assert launcher.entry(Path("policy.yaml"))["args"][:4] == ["--from", "veilgate==9.9.9", "veilgate", "run"]
    assert not launcher.warnings


def test_a_published_release_without_uvx_is_refused_not_guessed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("veilgate.launcher.shutil.which", lambda _name: None)
    with pytest.raises(ConfigError, match="uvx was not found"):
        resolve_launcher(PUBLISHED)


def test_a_local_build_is_started_through_its_own_environment_never_uvx() -> None:
    launcher = resolve_launcher(LOCAL)
    entry = launcher.entry(Path("policy.yaml"))
    assert launcher.kind == "local"
    assert "uvx" not in str(entry["command"]).lower() and "veilgate==" not in " ".join(entry["args"])  # type: ignore[arg-type]
    assert Path(sys.executable).parent == Path(str(entry["command"])).parent or entry["command"] == sys.executable
    assert any("not a published release" in w and "would run different code" in w for w in launcher.warnings)


# ── verification ──────────────────────────────────────────────────────────────
def test_a_launcher_that_runs_the_intended_build_verifies(tmp_path: Path) -> None:
    result = verify_launcher(fake_launcher(tmp_path, LOCAL), 30)
    assert result.ok and f"runs veilgate {VERSION}" in result.detail


@pytest.mark.parametrize(
    ("reports", "fragment"),
    [
        ({"version": "0.1.3-other", "package_path": HERE, "published": False, "reason": "x"}, "runs version 0.1.3-other"),
        ({"version": VERSION, "package_path": "/somewhere/else/veilgate", "published": True, "reason": "installed from an index"}, "not this build"),
    ],
)
def test_a_launcher_that_runs_other_code_is_not_verified_even_with_the_same_version(tmp_path: Path, reports: dict[str, object], fragment: str) -> None:
    """The substitution this guards against: the published release of the same version number is different code."""
    result = verify_launcher(fake_launcher(tmp_path, LOCAL, reports=reports), 30)
    assert not result.ok and fragment in result.detail


def test_a_uvx_launcher_must_report_a_published_release(tmp_path: Path) -> None:
    assert verify_launcher(fake_launcher(tmp_path, PUBLISHED, kind="uvx"), 30).ok
    local_reports = {"version": "9.9.9", "package_path": "/x", "published": False, "reason": "installed from a local file or directory"}
    result = verify_launcher(fake_launcher(tmp_path, PUBLISHED, kind="uvx", reports=local_reports), 30)
    assert not result.ok and "not a published release" in result.detail


@pytest.mark.parametrize(("mode", "fragment"), [("fail", "exited with code 3"), ("junk", "did not report its build"), ("slow", "did not answer within 0.5 s")])
def test_a_launcher_that_fails_hangs_or_babbles_is_not_verified(tmp_path: Path, mode: str, fragment: str) -> None:
    result = verify_launcher(fake_launcher(tmp_path, LOCAL, mode=mode), 0.5 if mode == "slow" else 30)
    assert not result.ok and fragment in result.detail
    assert "hunter2" not in result.detail and "sk-live" not in result.detail, "the launcher's output is sanitized"


def test_a_missing_command_is_not_verified() -> None:
    launcher = Launcher(kind="local", command="/no/such/veilgate-executable", build=LOCAL)
    result = verify_launcher(launcher, 5)
    assert not result.ok and "was not found" in result.detail


# ── adopt: the check runs before any write ────────────────────────────────────
NOTES = {"command": "python", "args": ["notes.py"]}


class Project:
    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.client = tmp_path / "mcp.json"
        self.policy = tmp_path / "policy.yaml"
        self.client.write_text(json.dumps({"mcpServers": {"notes": NOTES}}, indent=2), encoding="utf-8")

    def adopt(self, *extra: str) -> Any:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.dir.iterdir()}


@pytest.fixture
def checked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn the launcher check back on (the unit-test default skips it)."""
    monkeypatch.delenv("VEILGATE_ADOPT_NO_PRIME", raising=False)


def use(monkeypatch: pytest.MonkeyPatch, launcher: Launcher) -> None:
    monkeypatch.setattr("veilgate.adopt.resolve_launcher", lambda: launcher)


@pytest.mark.usefixtures("checked")
def test_adopt_writes_the_verified_launcher_as_the_client_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    launcher = fake_launcher(tmp_path, LOCAL)
    use(monkeypatch, launcher)
    project = Project(tmp_path)
    result = project.adopt()
    assert result.exit_code == 0, result.output
    entry = json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"]["veilgate"]
    assert entry == launcher.entry(project.policy)
    assert "Preparing and verifying the launcher" in result.output and f"Verified: runs veilgate {VERSION}" in result.output
    assert "Warning: fake warning" in result.output


@pytest.mark.usefixtures("checked")
@pytest.mark.parametrize(
    ("mode", "reports", "extra", "fragment"),
    [
        ("fail", None, [], "exited with code 3"),
        ("ok", {"version": VERSION, "package_path": "/another/checkout/veilgate", "published": False, "reason": "x"}, [], "not this build"),
        ("slow", None, ["--prime-timeout", "0.5"], "did not answer within 0.5 s"),
    ],
)
def test_a_failed_setup_check_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, reports: dict[str, object] | None, extra: list[str], fragment: str) -> None:
    use(monkeypatch, fake_launcher(tmp_path, LOCAL, mode=mode, reports=reports))
    project = Project(tmp_path)
    project.policy.write_text("# my policy\nversion: '1'\nextends: strict\nprotect: [mine]   # keep\n", encoding="utf-8")
    before = project.files()
    result = project.adopt(*extra)
    assert result.exit_code == 1
    assert "Setup check failed" in result.output and fragment in result.output and "Nothing was changed" in result.output
    assert {k: v for k, v in project.files().items() if not k.startswith("fake_veilgate")} == {k: v for k, v in before.items() if not k.startswith("fake_veilgate")}
    assert not list(tmp_path.glob("*.veilgate.bak*")) and not list(tmp_path.glob("*.lock")) and not list(tmp_path.glob("*.tmp"))
    assert "hunter2" not in result.output and "sk-live" not in result.output


@pytest.mark.usefixtures("checked")
def test_no_prime_writes_the_entry_unverified_and_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, fake_launcher(tmp_path, LOCAL, mode="fail"))
    project = Project(tmp_path)
    result = project.adopt("--no-prime")
    assert result.exit_code == 0 and "NOT VERIFIED" in result.output
    assert "mcpServers" in json.loads(project.client.read_text(encoding="utf-8"))


@pytest.mark.usefixtures("checked")
def test_a_dry_run_shows_the_launcher_without_running_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, fake_launcher(tmp_path, LOCAL, mode="fail"))
    project = Project(tmp_path)
    before = project.files()
    result = project.adopt("--dry-run")
    assert result.exit_code == 0 and "not prepared or verified in a dry run" in result.output and "Launcher: local" in result.output
    assert {k: v for k, v in project.files().items() if not k.startswith("fake_veilgate")} == {k: v for k, v in before.items() if not k.startswith("fake_veilgate")}


@pytest.mark.usefixtures("checked")
def test_an_existing_gateway_entry_is_kept_and_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, fake_launcher(tmp_path, LOCAL, mode="fail"))
    project = Project(tmp_path)
    mine = {"command": "/my/own/veilgate", "args": ["run", "--config", str(project.policy.resolve())], "note": "mine"}
    project.client.write_text(json.dumps({"mcpServers": {"veilgate": mine, "notes": NOTES}}), encoding="utf-8")
    result = project.adopt()
    assert result.exit_code == 0, result.output
    assert json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"] == {"veilgate": mine}
    assert "Launcher:" not in result.output


@pytest.mark.usefixtures("checked")
def test_the_uvx_note_names_the_cold_start_cost_and_the_documented_setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, fake_launcher(tmp_path, PUBLISHED, kind="uvx"))
    result = Project(tmp_path).adopt()
    assert result.exit_code == 0, result.output
    assert "295 MB" in result.output and "MCP_TIMEOUT" in result.output and "per its documentation" in result.output


@pytest.mark.usefixtures("checked")
def test_a_published_release_with_no_uvx_stops_before_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("veilgate.adopt.resolve_launcher", lambda: resolve_launcher(PUBLISHED))
    monkeypatch.setattr("veilgate.launcher.shutil.which", lambda _name: None)
    project = Project(tmp_path)
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1 and "uvx was not found" in result.output
    assert project.files() == before


# ── what an existing launcher reports (W9d: the hand-off compares the entry's build with the plugin's) ──────────────
def test_report_build_returns_what_the_launcher_reports(tmp_path: Path) -> None:
    launcher = fake_launcher(tmp_path, LOCAL)
    build, why = report_build(launcher.command, launcher.prefix, 30)
    assert build == LOCAL and why == ""


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("fail", "exited with code 3"), ("junk", "did not report its build"), ("slow", "did not answer within 1 s")],
)
def test_report_build_says_why_it_could_not(tmp_path: Path, mode: str, expected: str) -> None:
    launcher = fake_launcher(tmp_path, LOCAL, mode=mode)
    build, why = report_build(launcher.command, launcher.prefix, 1)
    assert build is None and expected in why
    assert "hunter2" not in why and "sk-live" not in why  # a launcher's error text never carries a secret out


def test_report_build_for_a_command_that_does_not_exist(tmp_path: Path) -> None:
    build, why = report_build(str(tmp_path / "no-such-veilgate"), [], 5)
    assert build is None and "was not found" in why


def test_a_crashing_engine_names_the_cause_not_the_traceback_head() -> None:
    """#4: a broken environment failed with a traceback whose head hid the missing module."""
    import sys

    from veilgate.launcher import report_build

    crash = "import sys; sys.stderr.write('Traceback (most recent call last):' + chr(10) + '  File ' + 'x' * 300 + chr(10) + \"ModuleNotFoundError: No module named 'pydantic_settings.sources.providers.nested_secrets'\" + chr(10)); sys.exit(1)"
    build, why = report_build(sys.executable, ["-c", crash], 30)
    assert build is None and "No module named 'pydantic_settings.sources.providers.nested_secrets'" in why
