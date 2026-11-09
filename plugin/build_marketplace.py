"""Build the local Claude Code marketplace for the Veilgate build installed in this environment (a prototype: nothing is published).

Run it with the Python of the environment Veilgate is installed in, so the plugin starts exactly that build:

    python plugin/build_marketplace.py <output dir>

The output directory becomes a marketplace (`<out>/.claude-plugin/marketplace.json`) with one plugin (`<out>/plugins/veilgate`). The plugin's
`.mcp.json` is generated here, not stored in the repository: it holds the launcher `veilgate.launcher.resolve_launcher` picked for this build
(a published release is started pinned through uvx; a local build through this environment's own executable, which stops working if the
environment is moved or deleted), checked with `verify_launcher` before anything is written, as `adopt` does. The static parts (manifest and
`scripts/gateway_guard.py`) are copied from `plugin/veilgate`.
"""

import json
import shutil
import sys
from pathlib import Path

from veilgate.exceptions import ConfigError
from veilgate.launcher import resolve_launcher, verify_launcher

PLUGIN_NAME = "veilgate"
MARKETPLACE_NAME = "veilgate-local"
TEMPLATE = Path(__file__).resolve().parent / PLUGIN_NAME
VERIFY_TIMEOUT_SECONDS = 600.0
GUARD = "${CLAUDE_PLUGIN_ROOT}/scripts/gateway_guard.py"


def build(out: Path) -> list[str]:
    """Write the marketplace into `out`; returns the launcher warnings to show."""
    marketplace_file = out / ".claude-plugin" / "marketplace.json"
    if out.exists() and any(out.iterdir()) and not marketplace_file.exists():
        raise ConfigError(f"{out} is not empty and is not a marketplace this script made; choose another directory. Nothing was changed.")
    launcher = resolve_launcher()
    verification = verify_launcher(launcher, VERIFY_TIMEOUT_SECONDS)
    if not verification.ok:
        raise ConfigError(f"Setup check failed: {verification.detail}. Nothing was changed.")

    plugin_dir = out / "plugins" / PLUGIN_NAME
    shutil.rmtree(plugin_dir, ignore_errors=True)
    shutil.copytree(TEMPLATE, plugin_dir, ignore=shutil.ignore_patterns("__pycache__"))
    mcp = {"mcpServers": {PLUGIN_NAME: {"command": sys.executable, "args": [GUARD, "--", launcher.command, *launcher.prefix]}}}
    (plugin_dir / ".mcp.json").write_text(json.dumps(mcp, indent=2) + "\n", encoding="utf-8")
    marketplace = {
        "name": MARKETPLACE_NAME,
        "description": "Local marketplace for the Veilgate plugin prototype",
        "owner": {"name": "Veilgate Authors"},
        "plugins": [{"name": PLUGIN_NAME, "source": f"./plugins/{PLUGIN_NAME}", "description": "Veilgate gateway for a project's MCP servers"}],
    }
    marketplace_file.parent.mkdir(parents=True, exist_ok=True)
    marketplace_file.write_text(json.dumps(marketplace, indent=2) + "\n", encoding="utf-8")
    print(f"Verified: {verification.detail} ({verification.seconds:g} s).")
    return launcher.warnings


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python plugin/build_marketplace.py <output dir>")
    try:
        warnings = build(Path(sys.argv[1]).resolve())
    except ConfigError as e:
        sys.exit(str(e))
    for warning in warnings:
        print(f"Warning: {warning}")
    print(f"Built marketplace '{MARKETPLACE_NAME}' in {Path(sys.argv[1]).resolve()}")
