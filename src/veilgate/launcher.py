"""How a client starts the gateway: pick a launcher that runs exactly this build, and verify it before anything is written.

- A published release is started pinned: `uvx --from veilgate==<version> veilgate run ...` (never the latest, never unpinned).
- A local or modified build is started through the executable of the environment it is installed in, so the client runs this code and not
  the published release of the same version number. That entry stops working if the environment is moved or deleted.
`verify_launcher` runs the configured command with `version` and compares what it reports with the build that was meant to run.
"""

import json
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from veilgate.build_info import BuildInfo, build_info
from veilgate.exceptions import ConfigError
from veilgate.utils.redact import sanitize_error_text


class Launcher(BaseModel):
    """A command that starts the gateway, and the build it is meant to start."""

    kind: Literal["uvx", "local"]
    command: str
    prefix: list[str] = Field(default_factory=list, description="Arguments before the veilgate subcommand.")
    build: BuildInfo
    warnings: list[str] = Field(default_factory=list)

    def entry(self, policy_path: Path) -> dict[str, object]:
        """The client config entry that starts the gateway on `policy_path`."""
        return {"command": self.command, "args": [*self.prefix, "run", "--config", str(policy_path.resolve())]}


class Verification(BaseModel):
    ok: bool
    detail: str
    seconds: float
    reported: dict[str, object] | None = None


def resolve_launcher(build: BuildInfo | None = None) -> Launcher:
    build = build or build_info()
    if build.published:
        uvx = shutil.which("uvx")
        if uvx is None:
            raise ConfigError("Veilgate is a published release here, which a client starts through uvx, but uvx was not found. Install uv (https://docs.astral.sh/uv/) and try again; nothing was changed.")
        return Launcher(kind="uvx", command=uvx, prefix=["--from", f"veilgate=={build.version}", "veilgate"], build=build)
    scripts = Path(sys.executable).parent
    executable = next((path for name in ("veilgate.exe", "veilgate") if (path := scripts / name).is_file()), None)
    command, prefix = (str(executable), []) if executable else (sys.executable, ["-m", "veilgate.cli"])
    warning = (
        f"This is a local build of veilgate {build.version}, not a published release ({build.reason}). The client entry runs this build "
        f"through {command}; 'uvx veilgate=={build.version}' would run different code, so no unpinned or version-only entry is written. "
        "The entry stops working if this environment is moved or deleted."
    )
    return Launcher(kind="local", command=command, prefix=prefix, build=build, warnings=[warning])


def verify_launcher(launcher: Launcher, timeout_seconds: float) -> Verification:
    """Run the configured command with `version` and check it reports the intended build. Never raises."""
    argv = [launcher.command, *launcher.prefix, "version"]
    start = time.perf_counter()

    def result(ok: bool, detail: str, reported: dict[str, object] | None = None) -> Verification:
        return Verification(ok=ok, detail=detail, seconds=round(time.perf_counter() - start, 2), reported=reported)

    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_seconds, check=False)
    except FileNotFoundError:
        return result(False, f"the command '{launcher.command}' was not found")
    except subprocess.TimeoutExpired:
        return result(False, f"the launcher did not answer within {timeout_seconds:g} s (a first uvx launch downloads dependencies; raise --prime-timeout)")
    except OSError as e:
        return result(False, f"the launcher could not be started: {sanitize_error_text(str(e))}")
    if done.returncode != 0:
        return result(False, f"the launcher exited with code {done.returncode}: {sanitize_error_text(done.stderr or done.stdout, 160)}")
    try:
        reported = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return result(False, f"the launcher did not report its build (output: {sanitize_error_text(done.stdout, 120)})")
    if not isinstance(reported, dict):
        return result(False, "the launcher did not report its build")
    if reported.get("version") != launcher.build.version:
        return result(False, f"the launcher runs version {reported.get('version')}, expected {launcher.build.version}", reported)
    if launcher.kind == "local" and Path(str(reported.get("package_path", ""))).resolve() != Path(launcher.build.package_path).resolve():
        return result(False, f"the launcher runs the code at {reported.get('package_path')}, not this build at {launcher.build.package_path}", reported)
    if launcher.kind == "uvx" and reported.get("published") is not True:
        return result(False, f"the launcher runs a build that is not a published release ({reported.get('reason')})", reported)
    return result(True, f"runs veilgate {reported.get('version')} from {reported.get('package_path')}", reported)


def report_build(command: str, prefix: Sequence[str], timeout_seconds: float) -> tuple[BuildInfo | None, str]:
    """Run `<command> <prefix> version` and return the build it reports, or None and why not. Never raises.

    For a launcher that already exists (a client entry, a plugin's `.mcp.json`), where there is no intended build to compare with.
    """
    try:
        done = subprocess.run([command, *prefix, "version"], capture_output=True, text=True, timeout=timeout_seconds, check=False, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return None, f"the command '{command}' was not found"
    except subprocess.TimeoutExpired:
        return None, f"it did not answer within {timeout_seconds:g} s"
    except OSError as e:
        return None, f"it could not be started: {sanitize_error_text(str(e))}"
    if done.returncode != 0:
        output = [line for line in (done.stderr or done.stdout).splitlines() if line.strip()]
        # A traceback names its cause on the last line; the head ("Traceback (most recent call last)", file paths) would hide it (#4)
        return None, f"it exited with code {done.returncode}: {sanitize_error_text(output[-1] if output else '', 300)}"
    try:
        return BuildInfo.model_validate(json.loads(done.stdout.strip().splitlines()[-1])), ""
    except (ValueError, IndexError):
        return None, f"it did not report its build (output: {sanitize_error_text(done.stdout, 120)})"
