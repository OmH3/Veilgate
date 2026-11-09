"""Command-line interface (CLI) for Veilgate Gateway."""

import asyncio
import base64
import json
import os
import shlex
import shutil
import threading
import time
import webbrowser
from pathlib import Path
from typing import Annotated

import numpy as np
import typer
import uvicorn
import yaml
from rich.console import Console
from rich.table import Table
from ulid import ULID

from veilgate.adopt import (
    AdoptionPlan,
    dry_run_report,
    list_backups,
    plan_adoption,
    restore,
    run_adoption,
)
from veilgate.approval_auth import ApprovalAuthError
from veilgate.build_info import build_info, package_digest
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import Transport, UpstreamSpec, VeilgatePolicy
from veilgate.config.settings import VeilgateSettings
from veilgate.dashboard.app import create_dashboard_app
from veilgate.dashboard.auth import DashboardAuth
from veilgate.exceptions import ConfigError
from veilgate.exceptions.types import UpstreamError
from veilgate.gateway import create_gateway_pipeline, create_gateway_server
from veilgate.handoff import (
    claude_config_dir,
    enabled_plugins,
    hand_off,
    plugin_roots,
    restore_entry,
    restore_would_expose,
)
from veilgate.integrations.claude_code import claude_state_path, other_scope_servers
from veilgate.launcher import Verification, verify_launcher
from veilgate.prepare import manifest_version, plugin_data_dir, prepare_engine
from veilgate.repositories.audit_repo import AuditRepository
from veilgate.repositories.catalog_repo import CatalogRepository
from veilgate.repositories.db import DatabaseManager
from veilgate.security.crypto import resolve_master_key
from veilgate.services.explain_service import ExplainService
from veilgate.services.models import SessionContext, ToolRef
from veilgate.services.upstream_registry import UpstreamRegistry
from veilgate.upstream_secrets import SERVICE as KEYRING_SERVICE
from veilgate.upstream_secrets import SecretError, SecretStore, resolve_mapping
from veilgate.utils.logging_utils import setup_logger

logger = setup_logger("veilgate.cli")

app = typer.Typer(
    name="veilgate",
    help="Veilgate: Local-First Zero-Trust MCP Privacy Firewall & Context-Diet Gateway.",
    no_args_is_help=True,
)

policy_app = typer.Typer(name="policy", help="Manage and promote Veilgate security policies.")
catalog_app = typer.Typer(name="catalog", help="Inspect, fingerprint, and approve tool catalogs.")
audit_app = typer.Typer(name="audit", help="Verify, export, and tail tamper-evident audit logs.")

app.add_typer(policy_app)
app.add_typer(catalog_app)
app.add_typer(audit_app)


@app.command()
def version() -> None:
    """Print which build this is as JSON: version, package path, whether it is a published release, and a digest of the code."""
    info = build_info()
    typer.echo(info.model_copy(update={"source_digest": package_digest(Path(info.package_path))}).model_dump_json())


@app.command()
def keygen() -> None:
    """Generate a new 32-byte AES-GCM master key and provision to OS keyring / fallback file."""
    raw_key = os.urandom(32)
    b64_key = base64.b64encode(raw_key).decode("utf-8")
    resolve_master_key(b64_key)
    typer.echo(f"Master key generated and securely provisioned:\n{b64_key}")


@policy_app.command("validate")
@app.command("validate")
def validate(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to policy.yaml"),
    ] = Path("./policy.yaml"),
    check_upstreams: Annotated[
        bool,
        typer.Option("--check-upstreams", help="Also start every upstream and list its tools; report PASS or FAIL per server"),
    ] = False,
    upstream_timeout: Annotated[
        float,
        typer.Option("--upstream-timeout", help="Seconds to wait for an upstream without its own timeout_seconds, with --check-upstreams"),
    ] = 10.0,
) -> None:
    """Validate and compile 3-layer policy document."""
    loader = PolicyLoader(policy_path=config)
    try:
        policy = loader.load(force_reload=True)
        typer.echo(
            f"Policy '{config}' is valid!\n"
            f"- Extends: {policy.extends}\n"
            f"- Upstreams ({len(policy.upstreams)}): {[u.id for u in policy.upstreams]}\n"
            f"- Protect keywords: {policy.protect}\n"
            f"- Drop keywords: {policy.drop}\n"
            f"- Tool rules: {len(policy.tools)}\n"
            f"- Learned grants: {len(policy.learned_grants)}"
        )
    except Exception as e:
        typer.secho(f"Policy validation failed: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e

    for upstream in policy.upstreams:
        for what, values in (("env", upstream.env), ("headers", upstream.headers)):
            try:
                resolve_mapping(values, SecretStore())
            except SecretError as e:
                typer.secho(f"WARNING {upstream.id}: its {what} cannot be resolved here, so the gateway will not start it ({e})", fg=typer.colors.YELLOW)

    if check_upstreams:
        results = asyncio.run(_check_upstreams(policy.upstreams, upstream_timeout))
        for upstream_id, passed, detail in results:
            typer.secho(f"{'PASS' if passed else 'FAIL'} {upstream_id}: {detail}", fg=typer.colors.GREEN if passed else typer.colors.RED)
        if not all(passed for _, passed, _ in results):
            raise typer.Exit(code=1)


async def _check_upstreams(upstreams: list[UpstreamSpec], timeout_seconds: float) -> list[tuple[str, bool, str]]:
    """Start every upstream at the same time, list its tools within its timeout, and report (id, passed, detail) in policy order."""
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=upstreams), default_timeout_seconds=timeout_seconds)

    async def check(upstream: UpstreamSpec) -> tuple[str, bool, str]:
        try:
            tools = await registry.list_tools_from_upstream(upstream)
        except UpstreamError as e:
            return upstream.id, False, f"{e.reason.value}: {e.safe_message}"
        return upstream.id, True, f"{len(tools)} tools"

    try:
        return list(await asyncio.gather(*(check(u) for u in upstreams)))
    finally:
        await registry.aclose()


@policy_app.command("init")
def policy_init(
    output_path: Annotated[Path, typer.Option("--output", "-o", help="Target path")] = Path("./policy.yaml"),
    profile: Annotated[str, typer.Option("--profile", "-p", help="Base profile: recommended or strict")] = "recommended",
    force: Annotated[bool, typer.Option("--force", help="Overwrite the file if it already exists")] = False,
) -> None:
    """Initialize a starter policy.yaml configuration file.

    The starter is the chosen profile with no upstreams and no invented protect/drop terms, except `secret`: the profile alone leaves
    a field named `secret` in clear, and the previous starter protected it. An existing file is never overwritten without --force.
    """
    if output_path.exists() and not force:
        typer.secho(f"'{output_path}' already exists; nothing was changed. Use --force to overwrite it.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    starter = {
        "version": "1",
        "extends": profile,
        "default_tool_allow": True,
        "upstreams": [],
        "protect": ["secret"],
    }
    with open(output_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(starter, f, sort_keys=False)
    typer.echo(f"SUCCESS | Created starter {profile} policy at {output_path}")


@policy_app.command("promote")
def policy_promote(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
) -> None:
    """Promote interactive dev grants from policy.learned.yaml into policy.yaml."""
    loader = PolicyLoader(policy_path=config)
    count = loader.promote_learned_grants()
    typer.echo(f"SUCCESS | Promoted {count} learned grants into {config}")


@app.command()
def explain(
    target: Annotated[str, typer.Argument(help="Tool name (e.g. invoicedb.get_invoice) or JSON string")],
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to policy.yaml"),
    ] = Path("./policy.yaml"),
) -> None:
    """Offline sub-50ms zero-LLM policy debugger for tools and payload shapes."""
    loader = PolicyLoader(policy_path=config)
    policy = loader.load()

    settings = VeilgateSettings(policy_path=config)

    async def _run_explain() -> None:
        pipeline, _ = await create_gateway_pipeline(settings, policy=policy, policy_loader=loader)
        explain_svc = ExplainService(policy, pipeline.acl, pipeline.catalog_svc)

        target_str = target.strip()
        if target_str.startswith("{"):
            try:
                payload = json.loads(target_str)
                explanations = explain_svc.explain_payload(payload)
                typer.echo(json.dumps([e.model_dump() for e in explanations], indent=2))
                return
            except json.JSONDecodeError:
                pass

        tool_exp = explain_svc.explain_tool(target_str)
        typer.echo(json.dumps(tool_exp.model_dump(), indent=2))

    asyncio.run(_run_explain())


@app.command()
def adopt(
    client: Annotated[str, typer.Option("--client", help="Target client: cursor, claude (Claude Desktop) or claude-code (the project's .mcp.json)")] = "cursor",
    mcp_json: Annotated[Path | None, typer.Option("--mcp-json", help="Explicit path to client mcp.json")] = None,
    output_policy: Annotated[Path, typer.Option("--output", "-o", help="Where to save policy.yaml")] = Path("./policy.yaml"),
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the plan and diffs; write nothing")] = False,
    restore_config: Annotated[bool, typer.Option("--restore", help="Restore the client config from a backup (default: the oldest)")] = False,
    backup: Annotated[Path | None, typer.Option("--backup", help="Backup file to use with --restore")] = None,
    transport_choice: Annotated[
        list[str] | None,
        typer.Option("--transport", help="Transport of a url server that declares no type, as NAME=http or NAME=sse (repeatable); never guessed"),
    ] = None,
    leave_direct: Annotated[
        list[str] | None,
        typer.Option("--leave-direct", help="Keep this client server outside Veilgate on purpose (repeatable); it stays reachable without Veilgate"),
    ] = None,
    no_prime: Annotated[
        bool,
        typer.Option("--no-prime", envvar="VEILGATE_ADOPT_NO_PRIME", help="Skip preparing and verifying the launcher; the new entry is written unverified"),
    ] = False,
    prime_timeout: Annotated[float, typer.Option("--prime-timeout", help="Seconds to wait for the launcher check (a first uvx launch downloads dependencies)")] = 600.0,
    no_keyring: Annotated[
        bool,
        typer.Option("--no-keyring", help="Do not store secrets in the OS keyring: the policy references environment variables you set instead"),
    ] = False,
) -> None:
    """Import upstream MCP servers from Cursor, Claude Desktop or Claude Code into the policy and rewire the client.

    An existing policy is merged, never replaced. Every changed file is backed up first; --restore undoes the rewiring.
    For Claude Code this rewires the project's .mcp.json only; servers in its user and local scopes are reported, never edited.
    """
    target_path = mcp_json
    if not target_path:
        if client.lower() == "cursor":
            target_path = Path(".cursor/mcp.json")
        elif client.lower() == "claude":
            appdata = os.environ.get("APPDATA", "~")
            target_path = Path(appdata) / "Claude" / "claude_desktop_config.json"
        elif client.lower() == "claude-code":
            target_path = Path(".mcp.json")
        else:
            typer.secho("Unsupported client. Choose 'cursor', 'claude' or 'claude-code'.", fg=typer.colors.RED)
            raise typer.Exit(code=1)

    if restore_config:
        if client.lower() == "claude-code":
            plugins, exposed = restore_would_expose(target_path, backup)
            if plugins and exposed:
                typer.secho(
                    f"Refused, nothing was changed: the Veilgate plugin ({', '.join(plugins)}) is enabled for this project, and restoring the original config "
                    f"would put {', '.join(exposed)} back into {target_path} outside Veilgate, next to the plugin's gateway that serves the same upstreams. "
                    "That would REMOVE protection. To keep the project protected and only switch which entry runs the gateway, use "
                    f"`veilgate handoff --restore --mcp-json {target_path}`. To remove protection on purpose, disable the plugin first "
                    "(`claude plugin disable veilgate`) and run this again.",
                    fg=typer.colors.RED,
                    err=True,
                )
                raise typer.Exit(code=1)
        try:
            result = restore(target_path, backup)
        except (ConfigError, OSError) as e:
            typer.secho(str(e), fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from e
        typer.echo(f"SUCCESS | Restored {target_path} from {result.restored_from} (servers: {', '.join(result.servers) or 'none'})")
        now_direct = [name for name in result.servers if name.lower() != "veilgate"]
        if now_direct:
            typer.secho(
                f"PROTECTION REMOVED | {', '.join(now_direct)} now run directly, outside Veilgate. To protect them again run `veilgate adopt --client {client}`.",
                fg=typer.colors.RED,
            )
        if not now_direct:
            typer.secho(
                "Warning: that backup has no servers besides 'veilgate'; older versions overwrote their backup with the rewired config. "
                f"Pick another with --backup. Available: {', '.join(str(p) for p in list_backups(target_path))}",
                fg=typer.colors.YELLOW,
            )
        if result.safety_backup:
            typer.echo(f"The config it replaced was saved to {result.safety_backup}. The policy file was left as it is.")
        return

    if not target_path.exists():
        typer.secho(f"Target config '{target_path}' not found.", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    transports: dict[str, str] = {}
    for choice in transport_choice or []:
        name, _, value = choice.rpartition("=")
        if not name:
            typer.secho(f"--transport takes NAME=http or NAME=sse, not '{choice}'; nothing was changed.", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1)
        transports[name] = value

    verified: list[Verification] = []

    def check_launcher(plan: AdoptionPlan) -> None:
        """Prepare the launcher (first launch downloads and compiles things) and check it runs the intended build, before any write."""
        if plan.launcher is None or no_prime:
            return
        typer.echo(f"Preparing and verifying the launcher ({plan.launcher.kind}); a first launch can take a while...")
        verification = verify_launcher(plan.launcher, prime_timeout)
        if not verification.ok:
            raise ConfigError(f"Setup check failed: {verification.detail}. Nothing was changed; your client config and policy are as they were.")
        verified.append(verification)

    try:
        if dry_run:
            client_config = json.loads(target_path.read_text(encoding="utf-8"))
            if not isinstance(client_config, dict):
                raise ConfigError(f"Client config '{target_path}' is not a JSON object, nothing was changed.")
            old_policy = output_policy.read_text(encoding="utf-8") if output_policy.exists() else None
            plan = plan_adoption(client_config, old_policy, output_policy, leave_direct or (), transports, use_keyring=not no_keyring)
            backups: list[Path] = []
        else:
            plan, backups = run_adoption(target_path, output_policy, leave_direct or (), transports, before_write=check_launcher, use_keyring=not no_keyring)
    except (ConfigError, OSError, ValueError) as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e

    for name in plan.direct:
        typer.secho(f"UNPROTECTED: {name} is reachable without Veilgate", fg=typer.colors.RED)

    def echo_claude_code_scopes() -> None:
        """Claude Code only: the servers in the scopes adopt does not edit (read only), which would still run without Veilgate."""
        if client.lower() != "claude-code":
            return
        scopes = other_scope_servers(target_path.resolve().parent, claude_state_path())
        if scopes.warning:
            typer.secho(f"Warning: {scopes.warning}", fg=typer.colors.YELLOW)
        for server in scopes.direct:
            typer.secho(
                f"UNPROTECTED: {server.name} ({server.scope} scope of Claude Code) is reachable without Veilgate; adopt does not edit that scope. "
                f"To route it through Veilgate, move it into {target_path} and adopt again (claude mcp remove {server.name} --scope {server.scope}).",
                fg=typer.colors.RED,
            )
        for entry in scopes.gateway_entries:
            if entry.scope == "local":
                typer.secho(
                    "Warning: a 'veilgate' server also exists in the local scope of Claude Code and takes precedence over the project entry "
                    "(per its documentation: local, then project, then user), so the entry written to the project file would not be used here.",
                    fg=typer.colors.YELLOW,
                )
            else:
                typer.echo("Note: a 'veilgate' server also exists in the user scope of Claude Code; the project entry takes precedence over it.")
        typer.secho(
            "NOT SCANNED: Claude Code's managed servers (managed-mcp.json, managedMcpServers), servers provided by plugins, and claude.ai connectors. "
            "Any of them can reach the model without Veilgate; check them in Claude Code itself (`/mcp`).",
            fg=typer.colors.YELLOW,
        )

    if plan.client_text is None and plan.policy_text is None:
        typer.secho(
            "Nothing to adopt: no servers other than 'veilgate' (or ones left direct) in the client config. No file was touched.",
            fg=typer.colors.YELLOW,
        )
        echo_claude_code_scopes()
        return

    def echo_mapping() -> None:
        typer.echo("Server names in your client become tool prefixes behind veilgate (prompts or permissions naming the old tools must change):")
        for server in plan.servers:
            typer.echo(f"  {server.name} -> {server.id} -> tools exposed as {server.id}_<tool> ({server.status}, {server.transport})")

    def echo_secrets() -> None:
        """Say where the secret values went, by name only: a value is never printed."""
        in_keyring = [secret for secret in plan.secrets if secret.store == "keyring"]
        to_set = [secret for secret in plan.secrets if secret.store == "env"]
        tense = "would be" if dry_run else "were"
        if in_keyring:
            typer.echo(
                f"Secrets: {len(in_keyring)} value(s) {tense} moved from the client config into the OS keyring (service '{KEYRING_SERVICE}') "
                f"and replaced by references in the policy: {', '.join(secret.name for secret in in_keyring)}."
            )
        if to_set:
            origin = "the original values stay in your client config until you adopt" if dry_run or not backups else f"the original values are in the backup {backups[0]}"
            typer.secho(
                f"Secrets: the OS keyring is not used (unavailable or --no-keyring). The policy references environment variables instead; set them where "
                f"the gateway runs (the operating-system environment, or the `env` of the veilgate entry in your client config), or those upstreams will not start "
                f"({origin}; values are never printed): "
                + ", ".join(f"{secret.env_var} (for {secret.name})" for secret in to_set),
                fg=typer.colors.YELLOW,
            )
        if plan.env_references:
            typer.echo(f"The policy keeps the client's own ${{NAME}} references; they must be set where the gateway runs: {', '.join(plan.env_references)}.")

    def echo_launcher() -> None:
        launcher = plan.launcher
        if launcher is None:
            return
        typer.echo(f"Launcher: {launcher.kind}: {launcher.command} {' '.join([*launcher.prefix, 'run', '--config', '...'])}")
        for warning in launcher.warnings:
            typer.secho(f"Warning: {warning}", fg=typer.colors.YELLOW)
        if dry_run:
            typer.echo("The launcher is not prepared or verified in a dry run.")
        elif verified:
            typer.echo(f"Verified: {verified[0].detail} ({verified[0].seconds:g} s).")
        else:
            typer.secho("NOT VERIFIED (--no-prime): the launcher was not run; check the client's first launch yourself.", fg=typer.colors.YELLOW)
        if launcher.kind == "uvx":
            typer.echo(
                "First launch: a published release downloads its dependencies on an empty cache (about 295 MB and 21 s in one measurement on one "
                "machine; a client with a short connect limit can give up). Claude Code's MCP startup timeout can be raised with the MCP_TIMEOUT "
                "environment variable (milliseconds; per its documentation)."
            )

    if dry_run:
        typer.echo(dry_run_report(plan, client_config, old_policy, target_path, output_policy))
        echo_mapping()
        echo_secrets()
        echo_launcher()
        echo_claude_code_scopes()
        typer.echo(f"DRY RUN | would add {len(plan.added)} ({', '.join(plan.added) or '-'}), keep {len(plan.kept)}. Nothing was written.")
        return

    typer.echo(f"SUCCESS | Adopted into {output_policy}: added {len(plan.added)} ({', '.join(plan.added) or '-'}), kept {len(plan.kept)}")
    echo_mapping()
    echo_secrets()
    echo_launcher()
    echo_claude_code_scopes()
    if client.lower() == "claude-code":
        typer.echo(
            "Claude Code asks you to approve the new 'veilgate' project server the first time it starts in this project (`claude mcp get veilgate` "
            "shows 'Pending approval' until then); a non-interactive `claude -p` loads project servers without asking (per its documentation)."
        )
    for path in backups:
        typer.echo(f"Backed up to {path}")
    typer.echo(f"SUCCESS | Rewired {target_path} to route through Veilgate Gateway! Undo with: veilgate adopt --restore --mcp-json {target_path}")


@app.command()
def prepare(
    plugin: Annotated[str | None, typer.Option("--plugin", help="Plugin id, e.g. veilgate@veilgate-local (default: the Veilgate plugin enabled for this directory)")] = None,
    force: Annotated[bool, typer.Option("--force", help="Build a new engine environment even if the recorded one is intact")] = False,
) -> None:
    """Prepare the Veilgate plugin's engine: check uv, then build a persistent environment from the plugin's bundled wheel.

    Needs uv on PATH and network access to the package index once. Run it before `veilgate handoff`: the plugin then starts that environment directly,
    without contacting the package index. It changes no client config, policy or key, and a failed preparation leaves what worked before as it was.
    """
    try:
        config_dir = claude_config_dir()
        plugins = [plugin] if plugin else enabled_plugins(Path.cwd(), config_dir)
        if len(plugins) != 1:
            raise ConfigError(
                "Cannot tell which plugin to prepare: " + (f"several are enabled ({', '.join(plugins)}); pass --plugin." if plugins else "the Veilgate plugin is not installed and enabled for this directory.")
                + " Nothing was changed."
            )
        root = next((r for r in plugin_roots(config_dir, plugins[0]) if (r / "dist").is_dir()), None)
        if root is None:
            raise ConfigError(f"Cannot find the installed files of {plugins[0]} (no dist/ folder with its wheel). Nothing was changed.")
        uv = shutil.which("uv")
        typer.echo(f"Checking uv: {uv or 'NOT FOUND'}")
        if uv is not None:
            typer.echo("Preparing the engine environment (the first time this downloads the gateway's dependencies, about 300 MB)...")
        result = prepare_engine(root, manifest_version(root), plugin_data_dir(config_dir, plugins[0]), uv, force=force)
    except (ConfigError, OSError) as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e
    prepared = result.prepared
    if not result.built:
        typer.echo(f"Already prepared: {prepared.executable} (code {prepared.code_digest}). Nothing was built ({result.seconds:g} s).")
    else:
        typer.echo(f"SUCCESS | Prepared the engine for {plugins[0]}: {prepared.executable} (code {prepared.code_digest}, {result.seconds:g} s).")
        if result.pruned:
            typer.echo(f"Removed older engine environments: {', '.join(result.pruned)}.")
    typer.echo(
        "The plugin now starts this engine without contacting the package index (it still needs uv to run its guard). Next, use it for the project: "
        f"`{prepared.executable} adopt --client claude-code`, then `{prepared.executable} handoff`."
    )


@app.command()
def handoff(
    mcp_json: Annotated[Path, typer.Option("--mcp-json", help="The project's .mcp.json")] = Path(".mcp.json"),
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Check and report; write nothing")] = False,
    restore_config: Annotated[bool, typer.Option("--restore", help="Put the project's 'veilgate' entry back (the plugin then stops itself)")] = False,
    accept_engine_change: Annotated[
        bool, typer.Option("--accept-engine-change", help="Hand off even though the plugin runs another build of Veilgate than the project entry")
    ] = False,
) -> None:
    """Hand a Claude Code project's gateway over from `adopt` to the Veilgate plugin.

    Removes the project's 'veilgate' entry from .mcp.json so the plugin is the only gateway. Refused unless the plugin is installed, enabled and runs,
    is the same build as the entry (or --accept-engine-change), and the entry uses this project's policy.yaml. The file is backed up first; --restore
    puts the entry back. Running it again changes nothing. Protection stays on either way; restoring the ORIGINAL servers (`adopt --restore`) is what removes it.
    """
    try:
        result = restore_entry(mcp_json) if restore_config else hand_off(mcp_json, dry_run=dry_run, accept_engine_change=accept_engine_change)
    except (ConfigError, OSError) as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e
    for note in result.notes:
        typer.secho(f"Warning: {note}", fg=typer.colors.YELLOW)
    plugins = ", ".join(result.plugins)
    undo = f"Undo with: veilgate handoff --restore --mcp-json {mcp_json}"
    if result.action == "handed-off" and dry_run:
        typer.echo(f"DRY RUN | would remove the 'veilgate' entry from {mcp_json}; the plugin ({plugins}) would serve this project. Nothing was written.")
    elif result.action == "handed-off":
        typer.echo(f"SUCCESS | Removed the 'veilgate' entry from {mcp_json}; the plugin ({plugins}) now serves this project (start a new Claude Code session).")
        typer.echo(f"Backed up to {result.backup}. {undo}")
        typer.echo("PROTECTION UNCHANGED | Veilgate still protects this project, now through the plugin; no server was moved out of the policy.")
    elif result.action == "already":
        typer.echo(f"Nothing to hand off: {mcp_json} has no 'veilgate' entry and the plugin ({plugins}) is enabled. No file was touched.")
    elif result.action == "restored":
        typer.echo(f"SUCCESS | Put the 'veilgate' entry back into {mcp_json}; the plugin refuses to start while it exists, so one gateway runs.")
        typer.echo(f"The file it replaced was saved to {result.backup}." if result.backup else "The file did not exist before.")
        typer.echo(
            "PROTECTION UNCHANGED | Veilgate still protects this project, now through the project entry. This did not put your original servers back; "
            "that is `veilgate adopt --restore`, which REMOVES protection."
        )
    else:
        typer.echo(f"Nothing to restore: {mcp_json} already has a 'veilgate' entry. No file was touched.")
    for name in result.direct:
        typer.secho(f"UNPROTECTED: {name} stays in {mcp_json} and runs without Veilgate (it is not in the policy).", fg=typer.colors.RED)


@audit_app.command("verify")
def audit_verify(
    db_path: Annotated[Path, typer.Option("--db", help="Path to SQLite database")] = Path("./veilgate.db"),
) -> None:
    """Verify cryptographic audit hash chain integrity."""
    settings = VeilgateSettings(db_path=db_path)

    async def _verify() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        repo = AuditRepository(mgr)
        is_valid, err = await repo.verify_chain()
        if is_valid:
            typer.secho("Cryptographic audit hash chain is INTACT and verified! No tampering detected.", fg=typer.colors.GREEN)
        else:
            typer.secho(f"SECURITY ALERT: Audit chain verification failed! {err}", fg=typer.colors.RED)
            raise typer.Exit(code=1)

    asyncio.run(_verify())


@audit_app.command("list")
@app.command("audit")
def audit_list(
    action: Annotated[str, typer.Argument(help="Action: verify or list")] = "verify",
    db_path: Annotated[Path, typer.Option("--db", help="Path to SQLite database")] = Path("./veilgate.db"),
    limit: Annotated[int, typer.Option("--limit", "-n", help="Number of records")] = 20,
) -> None:
    """List or verify audit events."""
    settings = VeilgateSettings(db_path=db_path)

    async def _audit() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        repo = AuditRepository(mgr)

        if action == "verify":
            is_valid, err = await repo.verify_chain()
            if is_valid:
                typer.secho("Cryptographic audit hash chain is INTACT and verified! No tampering detected.", fg=typer.colors.GREEN)
            else:
                typer.secho(f"SECURITY ALERT: Audit chain verification failed! {err}", fg=typer.colors.RED)
                raise typer.Exit(code=1)
        elif action == "list":
            events = await repo.list_events(limit=limit)
            for ev in events:
                typer.echo(f"[{ev.ts}] seq={ev.seq} kind={ev.kind} tool={ev.qualified_ref} reason={ev.reason}")

    asyncio.run(_audit())


@audit_app.command("tail")
def audit_tail(
    db_path: Annotated[Path, typer.Option("--db", help="Path to SQLite database")] = Path("./veilgate.db"),
    interval: Annotated[float, typer.Option("--interval", help="Polling interval in seconds")] = 1.0,
) -> None:
    """Tail audit events in real time."""
    settings = VeilgateSettings(db_path=db_path)

    async def _tail() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        repo = AuditRepository(mgr)
        last_seq = 0
        typer.echo("Tailing Veilgate audit stream (Ctrl+C to stop)...")

        while True:
            events = await repo.list_events(limit=20)
            new_events = [e for e in events if e.seq > last_seq]
            for ev in reversed(new_events):
                typer.echo(f"[{ev.ts}] seq={ev.seq} kind={ev.kind} tool={ev.qualified_ref} reason={ev.reason}")
                if ev.seq > last_seq:
                    last_seq = ev.seq
            await asyncio.sleep(interval)

    try:
        asyncio.run(_tail())
    except KeyboardInterrupt:
        typer.echo("\nStopped tailing audit log.")


@audit_app.command("export")
def audit_export(
    db_path: Annotated[Path, typer.Option("--db", help="Path to SQLite database")] = Path("./veilgate.db"),
    output: Annotated[Path, typer.Option("--output", "-o", help="Output file path")] = Path("./audit_export.jsonl"),
    format_type: Annotated[str, typer.Option("--format", "-f", help="Format: jsonl or csv")] = "jsonl",
) -> None:
    """Export tamper-evident audit log to JSONL or CSV file."""
    settings = VeilgateSettings(db_path=db_path)

    async def _export() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        repo = AuditRepository(mgr)
        events = await repo.list_events(limit=100_000)

        with open(output, "w", encoding="utf-8") as f:
            if format_type.lower() == "csv":
                f.write("seq,ts,event_id,session_id,kind,qualified_ref,reason\n")
                for e in events:
                    f.write(f'{e.seq},{e.ts},{e.event_id},{e.session_id},{e.kind},{e.qualified_ref or ""},{e.reason}\n')
            else:
                for e in events:
                    f.write(e.model_dump_json() + "\n")

        typer.echo(f"SUCCESS | Exported {len(events)} audit records to {output}")

    asyncio.run(_export())


@catalog_app.command("approve")
def catalog_approve(
    tool: Annotated[str, typer.Argument(help="Qualified tool name to approve (e.g. invoicedb.get_invoice)")],
    db_path: Annotated[Path, typer.Option("--db", help="Path to SQLite database")] = Path("./veilgate.db"),
) -> None:
    """Approve a quarantined tool, pin its current schema fingerprint, and unquarantine it."""
    settings = VeilgateSettings(db_path=db_path)

    async def _approve() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        repo = CatalogRepository(mgr)
        entry = await repo.get_tool(tool)
        if not entry:
            typer.secho(f"Tool '{tool}' not found in catalog.", fg=typer.colors.RED)
            raise typer.Exit(code=1)

        # Update pinned_fp to current fingerprint and unquarantine
        updated = entry.model_copy(update={"pinned_fp": entry.fingerprint, "status": "active"})
        await repo.upsert_tool(updated)
        typer.secho(f"SUCCESS | Tool '{tool}' approved and pinned to fingerprint {entry.fingerprint[:12]}!", fg=typer.colors.GREEN)

    asyncio.run(_approve())


@catalog_app.callback(invoke_without_command=True)
def catalog_callback(
    ctx: typer.Context,
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
    from_mcp_json: Annotated[Path | None, typer.Option("--from-mcp-json", help="Path to mcp.json directly")] = None,
    shapes: Annotated[bool, typer.Option("--shapes", help="Display observed response JSON shapes and classifications")] = False,
) -> None:
    """Inspect and tabulate upstream tool capabilities, risk ratings, and trust profiles."""
    if ctx.invoked_subcommand is None:
        catalog_impl(config=config, from_mcp_json=from_mcp_json, shapes=shapes)


@catalog_app.command("list")
def catalog_list(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
    from_mcp_json: Annotated[Path | None, typer.Option("--from-mcp-json", help="Path to mcp.json directly")] = None,
    shapes: Annotated[bool, typer.Option("--shapes", help="Display observed response JSON shapes and classifications")] = False,
) -> None:
    """List upstream tools registered in the catalog."""
    catalog_impl(config=config, from_mcp_json=from_mcp_json, shapes=shapes)


def catalog_impl(
    config: Path,
    from_mcp_json: Path | None,
    shapes: bool,
) -> None:
    """Implementation of catalog inspection and tabulation."""
    settings = VeilgateSettings(policy_path=config)
    loader = PolicyLoader(
        policy_path=config if not from_mcp_json else None,
        from_mcp_json=from_mcp_json,
    )

    async def _catalog() -> None:
        pipeline, db_manager = await create_gateway_pipeline(settings, policy_loader=loader)
        console = Console()

        if shapes:
            async with db_manager.connection() as conn:
                cursor = await conn.execute("SELECT * FROM schema_cache ORDER BY qualified_ref;")
                rows = await cursor.fetchall()

            table = Table(title="Veilgate Observed Schema Shapes & Classifications")
            table.add_column("Qualified Tool", style="cyan")
            table.add_column("Shape Fingerprint", style="magenta")
            table.add_column("Source", style="green")
            table.add_column("Classifications", style="yellow")

            for r in rows:
                table.add_row(r["qualified_ref"], r["shape_fingerprint"][:12], r["source"], r["classifications"])
            console.print(table)
            return

        tools = await pipeline.catalog_repo.list_tools()
        table = Table(title=f"Veilgate Tool Catalog ({len(tools)} tools registered)")
        table.add_column("Qualified Reference", style="cyan", no_wrap=True)
        table.add_column("Server", style="green")
        table.add_column("Capabilities", style="yellow")
        table.add_column("Risk Level", style="magenta")
        table.add_column("Trust", style="blue")
        table.add_column("Status", style="bold")
        table.add_column("Tokens", style="dim", justify="right")

        for t in tools:
            risk_style = "green" if t.risk_level == "LOW" else ("red" if t.risk_level in ("HIGH", "CRITICAL") else "yellow")
            status_style = "green" if t.status == "active" else "red"
            trust_label = "untrusted" if t.untrusted_tool else "trusted"
            table.add_row(
                t.qualified_ref,
                t.server_id,
                ", ".join(t.capabilities) or "read",
                f"[{risk_style}]{t.risk_level}[/{risk_style}]",
                trust_label,
                f"[{status_style}]{t.status}[/{status_style}]",
                str(t.schema_tokens),
            )
        console.print(table)

    asyncio.run(_catalog())


@app.command()
def dashboard(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
    port: Annotated[int, typer.Option("--port", "-p", help="Dashboard HTTP port")] = 8765,
    db: Annotated[Path | None, typer.Option("--db", help="Explicit path to SQLite database")] = None,
    no_browser: Annotated[bool, typer.Option("--no-browser", help="Print a one-time launch URL instead of opening the browser")] = False,
) -> None:
    """Launch the Veilgate operator and reviewer dashboard.

    The dashboard needs a session: this command opens the browser with a one-time code that the page exchanges for a session token, so
    nothing is copied by hand. A page opened without it cannot read or decide approvals.
    """
    settings = VeilgateSettings(policy_path=config, db_path=db) if db else VeilgateSettings(policy_path=config)
    mgr = DatabaseManager(settings.db_path)
    asyncio.run(mgr.initialize())
    try:
        auth = DashboardAuth()
        app_instance = create_dashboard_app(mgr, auth=auth)
    except ApprovalAuthError as e:
        typer.echo(f"Cannot start the dashboard: {e}", err=True)
        raise typer.Exit(code=1) from e
    typer.echo(f"Starting Veilgate Dashboard on http://localhost:{port} (Database: {settings.db_path})")
    launch_url = f"http://127.0.0.1:{port}/#code={auth.new_launch_code()}"
    if no_browser:
        typer.echo(f"One-time launch URL (valid for a minute, works once): {launch_url}")
    else:
        threading.Timer(1.0, webbrowser.open, args=(launch_url,)).start()
    uvicorn.run(app_instance, host="127.0.0.1", port=port, log_level="info")


@app.command()
def bench(
    iterations: Annotated[int, typer.Option("--iterations", "-n", help="Benchmark iterations")] = 100,
    db_path: Annotated[Path, typer.Option("--db", help="Path to benchmark SQLite database")] = Path("./bench.db"),
) -> None:
    """Run catalog discovery and minimization latency benchmarks."""
    settings = VeilgateSettings(db_path=db_path)
    loader = PolicyLoader()
    policy = loader.load()

    async def _run_bench() -> None:
        pipeline, mgr = await create_gateway_pipeline(settings, policy=policy)
        session = SessionContext(session_id="bench_ses")
        await pipeline.sessions.create_or_touch(session.session_id, transport="stdio")

        raw_payload = {
            "invoice_id": 9012,
            "vendor": "Acme Global",
            "contact_email": "finance@acme.example.com",
            "bank_account": "123456789012",
            "routing_number": "021000021",
            "internal_margin": "32.4%",
            "connection": "close",
            "etag": "W/109485",
        }
        ref = ToolRef(server="srv1", tool="get_invoice")

        # Warmup
        await pipeline.minimizer.minimize(raw_payload, ref, session, str(ULID()))

        timings: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            await pipeline.minimizer.minimize(raw_payload, ref, session, str(ULID()))
            timings.append((time.perf_counter() - t0) * 1000.0)

        mean_ms = float(np.mean(timings))
        p95_ms = float(np.percentile(timings, 95))

        console = Console()
        table = Table(title=f"Veilgate Latency Benchmark ({iterations} iterations)")
        table.add_column("Operation", style="cyan")
        table.add_column("Mean Latency", style="green")
        table.add_column("p95 Latency", style="yellow")
        table.add_column("SLA Target", style="magenta")
        table.add_row("Minimizer Egress Pipeline", f"{mean_ms:.2f} ms", f"{p95_ms:.2f} ms", "< 20.00 ms")
        console.print(table)

    asyncio.run(_run_bench())


@app.command()
def run(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
    from_mcp_json: Annotated[Path | None, typer.Option("--from-mcp-json", help="Wrap existing mcp.json directly in memory")] = None,
    wrap: Annotated[str | None, typer.Option("--wrap", help="Zero-config wrapper for single stdio command")] = None,
    transport: Annotated[str, typer.Option("--transport", help="Transport mode: stdio or http")] = "stdio",
    port: Annotated[int, typer.Option("--port", "-p", help="Port for HTTP transport")] = 8765,
) -> None:
    """Start the Veilgate Gateway server."""
    settings = VeilgateSettings(policy_path=config, http_port=port)
    loader = PolicyLoader(
        policy_path=config if not (from_mcp_json or wrap) else None,
        from_mcp_json=from_mcp_json,
    )

    policy = loader.load()

    # Zero-config --wrap mode
    if wrap:
        parts = shlex.split(wrap)
        cmd = parts[0]
        args = parts[1:] if len(parts) > 1 else []
        wrap_upstream = UpstreamSpec(
            id="wrapped",
            transport=Transport.STDIO,
            command=cmd,
            args=args,
        )
        policy.upstreams = [wrap_upstream]

    for name in policy.unprotected_servers:
        logger.warning(f"UNPROTECTED | {name} was left outside Veilgate on purpose and is reachable without it")

    async def _start() -> None:
        pipeline, _ = await create_gateway_pipeline(settings, policy=policy, policy_loader=loader)
        server = create_gateway_server(settings, pipeline)

        if transport.lower() == "http":
            typer.echo(f"Starting Veilgate Streamable HTTP Gateway on port {port}...")
            await server.run_async(transport="streamable-http", port=port)
        else:
            await pipeline.upstreams.warm_up(settings.upstream_warm_up_seconds)
            await server.run_async(transport="stdio")

    asyncio.run(_start())


if __name__ == "__main__":
    app()
