"""Command-line interface (CLI) for the Veilgate MVP gateway."""

import asyncio
import base64
import os
from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console
from rich.table import Table

from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline, create_gateway_server
from veilgate.repositories.audit_repo import AuditRepository
from veilgate.repositories.catalog_repo import CatalogRepository
from veilgate.repositories.db import DatabaseManager
from veilgate.security.crypto import resolve_master_key
from veilgate.utils.logging_utils import setup_logger

logger = setup_logger("veilgate.cli")

app = typer.Typer(
    name="veilgate",
    help="Veilgate MVP: a privacy firewall between AI agents and their MCP tools.",
    no_args_is_help=True,
)

policy_app = typer.Typer(name="policy", help="Create a starter policy.")
catalog_app = typer.Typer(name="catalog", help="List tools and release quarantined ones.")
audit_app = typer.Typer(name="audit", help="Verify, list and export the tamper-evident audit log.")

app.add_typer(policy_app)
app.add_typer(catalog_app)
app.add_typer(audit_app)

DbOption = Annotated[Path, typer.Option("--db", help="Path to SQLite database")]


@app.command()
def keygen() -> None:
    """Generate a new 32-byte AES-GCM master key and provision it."""
    raw_key = os.urandom(32)
    b64_key = base64.b64encode(raw_key).decode("utf-8")
    resolve_master_key(b64_key)
    typer.echo(f"Master key generated and securely provisioned:\n{b64_key}")


@policy_app.command("init")
def policy_init(
    output_path: Annotated[Path, typer.Option("--output", "-o", help="Target path")] = Path("./policy.yaml"),
    profile: Annotated[str, typer.Option("--profile", "-p", help="Base profile: recommended or strict")] = "recommended",
    force: Annotated[bool, typer.Option("--force", help="Overwrite the file if it already exists")] = False,
) -> None:
    """Initialize a starter policy.yaml configuration file."""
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


@audit_app.command("verify")
def audit_verify(db_path: DbOption = Path("./veilgate.db")) -> None:
    """Verify cryptographic audit hash chain integrity."""
    settings = VeilgateSettings(db_path=db_path)

    async def _verify() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        is_valid, err = await AuditRepository(mgr).verify_chain()
        if is_valid:
            typer.secho("Cryptographic audit hash chain is INTACT and verified! No tampering detected.", fg=typer.colors.GREEN)
        else:
            typer.secho(f"SECURITY ALERT: Audit chain verification failed! {err}", fg=typer.colors.RED)
            raise typer.Exit(code=1)

    asyncio.run(_verify())


@audit_app.command("list")
def audit_list(
    db_path: DbOption = Path("./veilgate.db"),
    limit: Annotated[int, typer.Option("--limit", "-n", help="Number of records")] = 20,
) -> None:
    """List recent audit events."""
    settings = VeilgateSettings(db_path=db_path)

    async def _list() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        for ev in await AuditRepository(mgr).list_events(limit=limit):
            typer.echo(f"[{ev.ts}] seq={ev.seq} kind={ev.kind} tool={ev.qualified_ref} reason={ev.reason}")

    asyncio.run(_list())


@audit_app.command("export")
def audit_export(
    db_path: DbOption = Path("./veilgate.db"),
    output: Annotated[Path, typer.Option("--output", "-o", help="Output file path")] = Path("./audit_export.jsonl"),
) -> None:
    """Export the audit log to a JSONL file."""
    settings = VeilgateSettings(db_path=db_path)

    async def _export() -> None:
        mgr = DatabaseManager(settings.db_path)
        await mgr.initialize()
        events = await AuditRepository(mgr).list_events(limit=100_000)
        with open(output, "w", encoding="utf-8") as f:
            for e in events:
                f.write(e.model_dump_json() + "\n")
        typer.echo(f"SUCCESS | Exported {len(events)} audit records to {output}")

    asyncio.run(_export())


@catalog_app.command("approve")
def catalog_approve(
    tool: Annotated[str, typer.Argument(help="Qualified tool name to approve (e.g. invoicedb.get_invoice)")],
    db_path: DbOption = Path("./veilgate.db"),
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
        await repo.upsert_tool(entry.model_copy(update={"pinned_fp": entry.fingerprint, "status": "active"}))
        typer.secho(f"SUCCESS | Tool '{tool}' approved and pinned to fingerprint {entry.fingerprint}", fg=typer.colors.GREEN)
        typer.echo("If policy.yaml also lists this tool under pinned_fingerprints, put this fingerprint there too: both pins must match.")

    asyncio.run(_approve())


@catalog_app.command("list")
def catalog_list(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
) -> None:
    """List upstream tools registered in the catalog."""
    settings = VeilgateSettings(policy_path=config)
    loader = PolicyLoader(policy_path=config)

    async def _catalog() -> None:
        pipeline, _ = await create_gateway_pipeline(settings, policy_loader=loader)
        tools = await pipeline.catalog_repo.list_tools()
        table = Table(title=f"Veilgate Tool Catalog ({len(tools)} tools registered)")
        for column in ("Tool", "Server", "Capabilities", "Risk", "Status"):
            table.add_column(column)
        for t in tools:
            table.add_row(t.qualified_ref, t.server_id, ", ".join(t.capabilities) or "read", t.risk_level, t.status)
        Console().print(table)

    asyncio.run(_catalog())


@app.command()
def run(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to policy.yaml")] = Path("./policy.yaml"),
) -> None:
    """Start the Veilgate gateway on stdio."""
    settings = VeilgateSettings(policy_path=config)
    loader = PolicyLoader(policy_path=config)

    async def _start() -> None:
        pipeline, _ = await create_gateway_pipeline(settings, policy_loader=loader)
        server = create_gateway_server(settings, pipeline)
        await pipeline.upstreams.warm_up(settings.upstream_warm_up_seconds)
        await server.run_async(transport="stdio")

    asyncio.run(_start())


if __name__ == "__main__":
    app()
