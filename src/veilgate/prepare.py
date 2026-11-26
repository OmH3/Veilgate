"""Prepare the Veilgate plugin's engine: a persistent virtual environment holding the gateway, built once from the wheel the plugin bundles (W9g).

Why: started with `uvx --from <wheel>`, the gateway re-resolves its dependencies against the package index at every start. With the index unreachable it then fails to
start even though everything is cached, and a cold start takes about as long as the client waits for a server (W9f). `veilgate prepare` is the explicit setup step: it
checks that uv is on PATH, builds the environment inside the plugin's data directory (Claude Code keeps that across plugin updates), verifies that the environment reports
the code of the bundled wheel, and records it in `engine/prepared.json`. The plugin's guard then starts that environment's `veilgate` directly: no uv resolution, no index,
one launch and no retry. `handoff` refuses a plugin whose engine is not prepared.

Rules:
- Needs uv on PATH and, once, network access to the package index (the wheel's dependencies are downloaded). Nothing else is touched: no client config, policy or key.
- Idempotent: if the recorded environment is intact, belongs to the plugin's current wheel and reports its code, nothing is built. `force` builds a new one anyway.
- A failed preparation leaves what worked before as it was: the new environment is built under its own unique name (a virtual environment cannot be moved), the record is replaced
  only after the new one has been verified, and a failed build is removed again.
- After a success, older environments are removed except the most recent one.

Windows path limit (#4): without long paths enabled, a file path over 259 characters cannot be created, and the deepest file in the environment sits about
115 characters below it. A profile directory long enough to cross that would leave files out silently and break the engine with a confusing import error, so the
build is refused up front with what to do instead. The environment's name is kept short (`<sha8>-<ms>`) for the same reason.

Known limits: the record holds absolute paths of this machine (it lives in the data directory, not in the package). The environment's Python comes from uv (`>=3.11`); a machine
with none installed makes uv download one. Disk: about 300 MB per environment, so up to two at a time.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from veilgate.build_info import digest_files
from veilgate.exceptions import ConfigError
from veilgate.launcher import report_build
from veilgate.utils.redact import sanitize_error_text

ENGINE_DIR = "engine"
MARKER_FILE = "prepared.json"
BUILD_TIMEOUT_SECONDS = 900.0
VERIFY_TIMEOUT_SECONDS = 120.0
UV_MISSING = (
    "uv was not found on PATH. The Veilgate plugin needs uv (it runs the plugin's guard with `uv run`), and this step needs it to build the engine environment. "
    "Install it from https://docs.astral.sh/uv/ and run this again. Nothing was changed."
)

WINDOWS_MAX_PATH = 259  # MAX_PATH (260) less the terminating null
ENV_DEEPEST_CHARS = 120  # longest file path inside a built environment, measured 114 (a beartype .pyc), plus margin

Runner = Callable[[list[str], float], subprocess.CompletedProcess[str]]


class Prepared(BaseModel):
    """The record of a prepared engine, `engine/prepared.json` in the plugin's data directory."""

    plugin_version: str
    wheel: str
    wheel_sha256: str
    code_digest: str
    executable: str
    env: str
    prepared_at: str


class PrepareResult(BaseModel):
    prepared: Prepared
    built: bool
    seconds: float
    pruned: list[str]


def plugin_data_dir(config_dir: Path, plugin_id: str) -> Path:
    """Where Claude Code keeps a plugin's data: `<config>/plugins/data/<id>`, the id with every character other than a letter, digit, `_` or `-` replaced by `-`."""
    return config_dir / "plugins" / "data" / "".join(c if c.isalnum() and c.isascii() or c in "_-" else "-" for c in plugin_id)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wheel_digest(wheel: Path) -> str:
    """The code digest of a wheel: the same value `veilgate version` reports for an environment holding exactly these files."""
    with zipfile.ZipFile(wheel) as archive:
        members = [(name[len("veilgate/") :], archive.read(name)) for name in archive.namelist() if name.startswith("veilgate/") and not name.endswith("/") and "__pycache__" not in name]
    return digest_files(members)


def manifest_version(plugin_root: Path) -> str:
    try:
        version = json.loads((plugin_root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError, AttributeError):
        return "unknown"
    return version if isinstance(version, str) else "unknown"


def bundled_wheel(plugin_root: Path) -> Path:
    wheels = sorted((plugin_root / "dist").glob("veilgate-*.whl"))
    if len(wheels) != 1:
        raise ConfigError(f"The plugin at '{plugin_root}' should bundle exactly one veilgate wheel in dist/, found {len(wheels)}. Nothing was changed.")
    return wheels[0]


def venv_python(env_dir: Path) -> Path:
    return env_dir / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")


def engine_executable(env_dir: Path) -> Path:
    return env_dir / ("Scripts" if os.name == "nt" else "bin") / ("veilgate.exe" if os.name == "nt" else "veilgate")


def read_prepared(data_dir: Path) -> Prepared | None:
    try:
        return Prepared.model_validate_json((data_dir / ENGINE_DIR / MARKER_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def prepared_problem(prepared: Prepared | None, plugin_root: Path) -> str | None:
    """Why the recorded environment cannot start this plugin's bundled engine, or None when it can (a cheap check: nothing is run)."""
    if prepared is None:
        return "the engine has not been prepared (there is no engine/prepared.json in the plugin's data directory)"
    wheel = plugin_root / "dist" / prepared.wheel
    if not wheel.is_file():
        return f"the wheel the engine was prepared from ({prepared.wheel}) is not in this plugin any more"
    if sha256_file(wheel) != prepared.wheel_sha256:
        return "the engine was prepared for another version of this plugin (the plugin was updated)"
    if not Path(prepared.executable).is_file():
        return "the prepared engine's executable is missing"
    return None


def long_paths_enabled() -> bool:
    """Windows: whether the LongPathsEnabled policy is on. Unreadable counts as off."""
    if sys.platform != "win32":
        return True
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
            return bool(winreg.QueryValueEx(key, "LongPathsEnabled")[0])
    except OSError:
        return False


def path_limit_problem(env_dir: Path, windows: bool, long_paths: bool) -> str | None:
    """Why the environment cannot be built at `env_dir` (Windows, long paths off, too deep), or None."""
    deepest = len(str(env_dir)) + 1 + ENV_DEEPEST_CHARS
    if not windows or long_paths or deepest <= WINDOWS_MAX_PATH:
        return None
    return (
        f"The engine would be built at '{env_dir}' ({len(str(env_dir))} characters), so its deepest files would need about {deepest} characters, over the "
        f"Windows limit of {WINDOWS_MAX_PATH}. Either enable long paths (as administrator: `reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem /v "
        "LongPathsEnabled /t REG_DWORD /d 1 /f`, then restart Claude Code) or use a shorter Claude Code config directory (CLAUDE_CONFIG_DIR). Nothing was changed."
    )


def _run(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)


def _step(run: Runner, label: str, argv: list[str]) -> None:
    try:
        done = run(argv, BUILD_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as e:
        raise ConfigError(f"Preparing the engine failed at '{label}': it did not finish within {BUILD_TIMEOUT_SECONDS:g} s. Anything prepared before still works.") from e
    except OSError as e:
        raise ConfigError(f"Preparing the engine failed at '{label}': {sanitize_error_text(str(e))}. Anything prepared before still works.") from e
    if done.returncode != 0:
        raise ConfigError(
            f"Preparing the engine failed at '{label}' (exit {done.returncode}): {sanitize_error_text(done.stderr or done.stdout, 500)} "
            "If this says the package index could not be reached, preparation needs network access once. Anything prepared before still works."
        )


def _write_record(data_dir: Path, prepared: Prepared) -> None:
    engine = data_dir / ENGINE_DIR
    fd, tmp_name = tempfile.mkstemp(dir=engine, prefix=f"{MARKER_FILE}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(prepared.model_dump_json(indent=2))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, engine / MARKER_FILE)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


def _build_order(env_dir: Path) -> tuple[int, float]:
    """Newest-build-first ordering key: the millisecond stamp in the name (`<sha8>-<ms>`; `<sha16>-<ms>` before #4, fixed when the environment was built). A directory's modification
    time moves whenever anything touches the directory (a scanner, an indexer, a later file), so it only breaks ties and ranks names without a stamp last (T19)."""
    stamp = env_dir.name.rpartition("-")[2]
    return (int(stamp) if stamp.isdigit() else -1, env_dir.stat().st_mtime)


def prune(data_dir: Path, keep: Path) -> list[str]:
    """Remove older environments, keeping `keep` and the most recent other one."""
    engine = data_dir / ENGINE_DIR
    others = sorted((p for p in engine.iterdir() if p.is_dir() and p != keep and not p.name.startswith(".")), key=_build_order, reverse=True)
    removed = []
    for old in others[1:]:
        shutil.rmtree(old, ignore_errors=True)
        removed.append(old.name)
    return removed


def prepare_engine(plugin_root: Path, plugin_version: str, data_dir: Path, uv: str | None, force: bool = False, run: Runner = _run) -> PrepareResult:
    """Check uv, then build (or confirm) the persistent engine environment for the wheel `plugin_root` bundles. See the module docstring for the rules."""
    if uv is None:
        raise ConfigError(UV_MISSING)
    started = time.time()
    wheel = bundled_wheel(plugin_root)
    sha, code = sha256_file(wheel), wheel_digest(wheel)
    existing = read_prepared(data_dir)
    if not force and existing is not None and prepared_problem(existing, plugin_root) is None:
        build, _ = report_build(existing.executable, [], VERIFY_TIMEOUT_SECONDS)
        if build is not None and build.source_digest == code:
            return PrepareResult(prepared=existing, built=False, seconds=round(time.time() - started, 1), pruned=[])
    engine = data_dir / ENGINE_DIR
    problem = path_limit_problem(engine / f"{sha[:8]}-{time.time_ns() // 1_000_000}", sys.platform == "win32", long_paths_enabled())
    if problem:
        raise ConfigError(problem)
    engine.mkdir(parents=True, exist_ok=True)
    stamp = time.time_ns() // 1_000_000  # millisecond stamp; two builds in one millisecond (a fast machine, a fake uv) must not share a name,
    while (engine / f"{sha[:8]}-{stamp}").exists():  # so move on to the next free one: the order by stamp still holds
        stamp += 1
    env_dir = engine / f"{sha[:8]}-{stamp}"  # a unique name per build, so a rebuild never touches the environment in use
    try:
        _step(run, "uv venv", [uv, "venv", "--quiet", "--python", ">=3.11", str(env_dir)])
        _step(run, "uv pip install", [uv, "pip", "install", "--quiet", "--compile-bytecode", "--python", str(venv_python(env_dir)), str(wheel)])  # uv leaves no .pyc by default: the first start would compile them
        executable = engine_executable(env_dir)
        build, why = report_build(str(executable), [], VERIFY_TIMEOUT_SECONDS)
        if build is None:
            raise ConfigError(f"The prepared engine does not run ({why}). Anything prepared before still works.")
        if build.source_digest != code:
            raise ConfigError(f"The prepared engine reports code {build.source_digest or 'unknown'}, not the bundled wheel's {code}. Anything prepared before still works.")
    except BaseException:
        shutil.rmtree(env_dir, ignore_errors=True)  # a half-built environment is never left behind, and the old record is untouched
        raise
    prepared = Prepared(
        plugin_version=plugin_version, wheel=wheel.name, wheel_sha256=sha, code_digest=code, executable=str(executable), env=env_dir.name,
        prepared_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    _write_record(data_dir, prepared)
    return PrepareResult(prepared=prepared, built=True, seconds=round(time.time() - started, 1), pruned=prune(data_dir, env_dir))
