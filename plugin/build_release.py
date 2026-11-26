"""Build the portable release-candidate package of the Veilgate plugin: a marketplace directory and a zip of it, with the gateway bundled as a wheel
and no machine-specific path anywhere. Nothing is published.

Run it with a Python that has veilgate installed (for the code digest) and uv on PATH:

    python plugin/build_release.py <output dir>

Output (in `<output dir>`): `veilgate-marketplace-<plugin version>/` (the marketplace; extracting the zip gives the same layout), `veilgate-plugin-<plugin version>.zip`
and `SHA256SUMS.txt`. The plugin's `.mcp.json` names only `uv` and `${CLAUDE_PLUGIN_ROOT}`: the guard runs with `uv run --offline` (standard library only, no package
index) and starts the engine environment that `veilgate prepare` built from the bundled wheel (W9g); an unprepared plugin refuses to start and says so. The wheel is
built from the working tree with `uv build`; its code digest is checked against the tree's. The package is scanned for the build machine's own paths and for absolute
paths; any finding stops the build (the directory is left for inspection). What it needs on the machine that installs it: Claude Code, uv, and network access to the
package index once, for `veilgate prepare` (the wheel's dependencies).
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from veilgate.build_info import package_digest
from veilgate.exceptions import ConfigError
from veilgate.prepare import wheel_digest

PLUGIN_NAME = "veilgate"
MARKETPLACE_NAME = "veilgate"  # the published marketplace (github.com/OmH3/veilgate-plugin); build_marketplace.py keeps "veilgate-local" for development builds
HERE = Path(__file__).resolve().parent
REPO = HERE.parent
TEMPLATE = HERE / PLUGIN_NAME
ABSOLUTE_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|/Users/|/home/|\\Users\\")
TEXT_SUFFIXES = {".py", ".json", ".md", ".txt", ".yaml", ".yml", ".html", ".toml", ".cfg", ".css", ".js", ".mjs", ".svg"}
ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def mcp_config() -> dict[str, object]:
    """The plugin's server: `uv run --offline` starts the guard (standard library only, so no package index is needed), and the guard starts the engine that
    `veilgate prepare` built. Only `uv` and `${CLAUDE_PLUGIN_ROOT}` are named."""
    root = "${CLAUDE_PLUGIN_ROOT}"
    return {"mcpServers": {PLUGIN_NAME: {"command": "uv", "args": ["run", "--no-project", "--offline", "--quiet", f"{root}/scripts/gateway_guard.py"]}}}


def build_wheel(out_dir: Path) -> Path:
    done = subprocess.run(["uv", "build", "--wheel", "--out-dir", str(out_dir), str(REPO)], capture_output=True, text=True, check=False)
    wheels = sorted(out_dir.glob("*.whl"))
    if done.returncode != 0 or len(wheels) != 1:
        raise ConfigError(f"uv build failed (exit {done.returncode}): {done.stderr.strip()[-300:]}")
    return wheels[0]


def forbidden_strings() -> list[str]:
    """The build machine's own paths and name: none of them may appear in the package."""
    home = Path.home()
    found = {str(home), home.as_posix(), str(REPO), REPO.as_posix(), tempfile.gettempdir(), Path(tempfile.gettempdir()).as_posix(), sys.prefix, Path(sys.prefix).as_posix(), home.name}
    return sorted(s for s in found if len(s) >= 4)


def scan_text(label: str, text: str, forbidden: list[str], generic: bool) -> list[str]:
    findings = [f"{label}: contains the build machine's '{s}'" for s in forbidden if s.lower() in text.lower()]
    if generic and (match := ABSOLUTE_PATH.search(text)):
        findings.append(f"{label}: contains an absolute path ('{text[match.start() : match.start() + 40].splitlines()[0]}')")
    return findings


def scan_portability(root: Path, forbidden: list[str]) -> list[str]:
    """Findings (empty when portable). Text files are scanned for the build machine's strings and for absolute paths; the wheel's text members for the
    build machine's strings only (the engine's own source may legitimately mention a drive letter in a comment)."""
    findings: list[str] = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        label = path.relative_to(root).as_posix()
        if path.suffix == ".whl":
            with zipfile.ZipFile(path) as archive:
                for name in archive.namelist():
                    if Path(name).suffix in TEXT_SUFFIXES:
                        findings += scan_text(f"{label}!{name}", archive.read(name).decode("utf-8", errors="replace"), forbidden, generic=False)
        elif path.suffix in TEXT_SUFFIXES or path.name in {"LICENSE", "SHA256SUMS.txt"}:
            findings += scan_text(label, path.read_text(encoding="utf-8", errors="replace"), forbidden, generic=True)
    mcp = json.loads((root / "plugins" / PLUGIN_NAME / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"][PLUGIN_NAME]
    if Path(str(mcp["command"])).is_absolute():
        findings.append(f".mcp.json: the command is an absolute path ({mcp['command']})")
    return findings


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_zip(root: Path, target: Path) -> None:
    """A zip of the marketplace with its files in path order and fixed timestamps, so the same files give the same bytes."""
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo(path.relative_to(root).as_posix(), date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, path.read_bytes())


def build(out: Path) -> dict[str, object]:
    version = json.loads((TEMPLATE / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
    root = out / f"veilgate-marketplace-{version}"
    if root.exists():
        if not (root / ".claude-plugin" / "marketplace.json").exists():
            raise ConfigError(f"{root} exists and is not a marketplace this script made; nothing was changed.")
        shutil.rmtree(root)
    with tempfile.TemporaryDirectory() as scratch:
        wheel = build_wheel(Path(scratch))
        expected = package_digest(REPO / "src" / "veilgate")
        if wheel_digest(wheel) != expected:
            raise ConfigError(f"the wheel's code ({wheel_digest(wheel)}) is not the working tree's ({expected}); nothing was written.")
        plugin_dir = root / "plugins" / PLUGIN_NAME
        shutil.copytree(TEMPLATE, plugin_dir, ignore=shutil.ignore_patterns("__pycache__"))
        (plugin_dir / "dist").mkdir()
        shutil.copy(wheel, plugin_dir / "dist" / wheel.name)
    shutil.copy(REPO / "LICENSE", plugin_dir / "LICENSE")
    (plugin_dir / ".mcp.json").write_text(json.dumps(mcp_config(), indent=2) + "\n", encoding="utf-8")
    marketplace = {
        "name": MARKETPLACE_NAME,
        "description": "Veilgate: a local-first privacy gateway for Claude Code's MCP servers",
        "owner": {"name": "Veilgate Authors", "url": "https://github.com/OmH3"},
        "plugins": [{"name": PLUGIN_NAME, "source": f"./plugins/{PLUGIN_NAME}", "description": "Masks PII and secrets in MCP tool results and blocks them from leaving through outbound tools"}],
    }
    (root / ".claude-plugin").mkdir(parents=True, exist_ok=True)
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(marketplace, indent=2) + "\n", encoding="utf-8")
    findings = scan_portability(root, forbidden_strings())
    if findings:
        raise ConfigError("the package is not portable, nothing was zipped:\n  - " + "\n  - ".join(findings))
    archive = out / f"veilgate-plugin-{version}.zip"
    write_zip(root, archive)
    lines = [f"{sha256(archive.read_bytes())}  {archive.name}"] + [f"{sha256(p.read_bytes())}  {p.relative_to(root).as_posix()}" for p in sorted(root.rglob("*")) if p.is_file()]
    (out / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"version": version, "wheel": wheel.name, "code_digest": expected, "marketplace": str(root), "zip": str(archive), "zip_sha256": lines[0].split()[0]}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python plugin/build_release.py <output dir>")
    try:
        print(json.dumps(build(Path(sys.argv[1]).resolve()), indent=2))
    except ConfigError as e:
        sys.exit(str(e))
