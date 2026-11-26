"""Read-only tools on real local filesystem/SQLite/Git MCP servers over stdio.

Creates synthetic data directly in a fresh output directory. Compares a warmed
direct connection, reconnecting direct connection, and persistent stdio gateway.
The production gateway reuses local upstream connections after discovery.
"""

import argparse
import asyncio
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

import yaml
from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from benchmarks.measurement import canonical, sha256, stats, wire_result
from benchmarks.run_evaluation import append, quiet_logs, snapshot, write_json


async def measured(client, tool, args):
    start = time.perf_counter_ns()
    try:
        result = await client.call_tool(tool, args, raise_on_error=False)
        elapsed = (time.perf_counter_ns()-start)/1e6
        return elapsed, result, None
    except Exception as exc:
        return (time.perf_counter_ns()-start)/1e6, None, str(exc)


def correct(result, marker):
    return result is not None and not result.is_error and marker in canonical(wire_result(result))


async def preflight(specs, tasks, output):
    """Check each external server before measuring; retain its startup stderr."""
    failures = []
    for spec in specs:
        log = output / f"preflight-{spec['id']}.stderr.log"
        record = {"server": spec["id"], "stderr": str(log)}
        try:
            target = StdioTransport(command=spec["command"], args=spec["args"], log_file=log)
            async with Client(target, timeout=120) as client:
                names = [tool.name for tool in await client.list_tools()]
                expected = tasks[spec["id"]][0]
                if expected not in names:
                    raise RuntimeError(f"Missing expected tool: {expected}")
                record.update(ok=True, tools=names)
        except Exception as exc:
            record.update(ok=False, error=str(exc))
            failures.append(f"{spec['id']}: {exc}; see {log}")
        append(output / "preflight.jsonl", record)
        print(f"Preflight {spec['id']}: {'PASS' if record['ok'] else 'FAIL'}", flush=True)
    if failures:
        raise RuntimeError("External MCP preflight failed before measurement:\n" + "\n".join(failures))


async def main(args):
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    snapshot(output, args)
    runtime = output / "runtime"
    runtime.mkdir()
    data_dir = runtime / "data"
    data_dir.mkdir()
    payload = {"marker": "bench-ok", "api_key": "fixture_secret_not_a_real_credential",
               "description": "public words " * 500}
    (data_dir / "record.json").write_text(canonical(payload), encoding="utf-8")
    db_path = runtime / "records.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE synthetic (id INTEGER PRIMARY KEY, marker TEXT, api_key TEXT)")
        conn.execute("INSERT INTO synthetic VALUES (1, ?, ?)", (payload["marker"], payload["api_key"]))
    repo = runtime / "git-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "--initial-branch=benchmark", str(repo)], check=True, capture_output=True)
    (repo / "item.txt").write_text("Synthetic benchmark file; no commit or remote.\n", encoding="utf-8")
    specs = [
        {"id": "fs", "transport": "stdio", "command": shutil.which("node"), "args": [str(args.fs_script.resolve()), str(data_dir)]},
        {"id": "db", "transport": "stdio", "command": str(args.sqlite_exe.resolve()), "args": ["--db-path", str(db_path)]},
        {"id": "git", "transport": "stdio", "command": str(args.git_exe.resolve()), "args": ["--repository", str(repo)]},
    ]
    tasks = {"fs": ("read_text_file", {"path": str(data_dir / "record.json")}, "bench-ok"),
             "db": ("read_query", {"query": "SELECT marker, api_key FROM synthetic WHERE id=1"}, "bench-ok"),
             "git": ("git_status", {"repo_path": str(repo)}, "item.txt")}
    policy = {"version": "1", "extends": "recommended", "default_tool_allow": False,
              "diet": {"mode": "full"}, "upstreams": specs,
              "tools": [{"match": f"{server}.{tool}", "allow": True, "capabilities": ["read"]}
                        for server, (tool, _, _) in tasks.items()]}
    (output / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    executable_manifest = {spec["id"]: {"command": spec["command"],
        "binary_sha256": sha256(Path(spec["command"]).read_bytes())} for spec in specs}
    executable_manifest["fs"]["script_sha256"] = sha256(args.fs_script.read_bytes())
    executable_manifest["fs"]["package"] = json.loads((args.fs_script.parent.parent / "package.json").read_text())
    for label, exe in (("db", args.sqlite_exe), ("git", args.git_exe)):
        site = exe.parent.parent / "Lib" / "site-packages"
        if not site.exists():
            site = exe.parent.parent
        executable_manifest[label]["distribution_metadata"] = {
            str(p.parent.name): p.read_text(encoding="utf-8")
            for p in site.glob("mcp_server_*.dist-info/METADATA")}
    write_json(output / "upstreams.json", executable_manifest)
    rows = []
    quiet_logs()
    await preflight(specs, tasks, output)
    for run in range(args.runs):
        folder = runtime / f"run-{run}"
        folder.mkdir()
        (folder / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
        target = StdioTransport(command=sys.executable,
            args=[str(ROOT / "benchmarks" / "stdio_gateway.py"), str(folder)],
            log_file=folder / "gateway.stderr.log")
        startup = time.perf_counter_ns()
        async with Client(target, timeout=120) as gateway:
            try:
                tools = await gateway.list_tools()
            except Exception as exc:
                raise RuntimeError(f"Gateway discovery failed; see {folder / 'gateway.stderr.log'}") from exc
            append(output / "startup.jsonl", {"run": run, "initialize_and_discover_ms": (time.perf_counter_ns()-startup)/1e6,
                "tools": [t.name for t in tools]})
            for spec in specs:
                tool, call_args, marker = tasks[spec["id"]]
                upstream_target = StdioTransport(command=spec["command"], args=spec["args"])
                async with Client(upstream_target, timeout=120) as direct:
                    available = await direct.list_tools()
                    append(output / "catalog.jsonl", {"run": run, "server": spec["id"],
                        "tools": [t.model_dump(mode="json", exclude_none=True) for t in available]})
                    if tool not in {t.name for t in available}:
                        raise RuntimeError(f"Missing expected tool: {spec['id']}.{tool}")
                    for i in range(-1, args.iterations):
                        row = dict(run=run, server=spec["id"], tool=tool, iteration=i)
                        order = ["direct_warm", "direct_reconnect", "protected"]
                        offset = (i+1) % len(order)
                        order = order[offset:] + order[:offset]
                        for mode in order:
                            if mode == "direct_warm":
                                elapsed, result, error = await measured(direct, tool, call_args)
                            elif mode == "protected":
                                elapsed, result, error = await measured(gateway, f"{spec['id']}_{tool}", call_args)
                            else:
                                started = time.perf_counter_ns()
                                try:
                                    # A new Client around upstream_target would reuse its
                                    # live session. Own a fresh process and await cleanup.
                                    reconnect_target = StdioTransport(
                                        command=spec["command"], args=spec["args"], keep_alive=False)
                                    async with Client(reconnect_target, timeout=120) as fresh:
                                        _, result, error = await measured(fresh, tool, call_args)
                                    elapsed = (time.perf_counter_ns()-started)/1e6
                                except Exception as exc:
                                    elapsed, result, error = (time.perf_counter_ns()-started)/1e6, None, str(exc)
                            row[mode+"_ms"] = elapsed
                            row[mode+"_ok"] = correct(result, marker)
                            if error:
                                row[mode+"_error"] = error
                            if i == 0:
                                append(output / "response_samples.jsonl", dict(run=run, server=spec["id"], mode=mode,
                                    response=wire_result(result) if result else None, error=error))
                        row["delta_vs_warm_ms"] = row["protected_ms"]-row["direct_warm_ms"]
                        row["delta_vs_reconnect_ms"] = row["protected_ms"]-row["direct_reconnect_ms"]
                        if i >= 0:
                            rows.append(row)
                            append(output / "latency.jsonl", row)
                print(f"Real stdio run {run+1}/{args.runs}: {spec['id']} complete", flush=True)
    summary = {}
    for server in tasks:
        selected = [r for r in rows if r["server"]==server]
        good = [r for r in selected if all(r[m+"_ok"] for m in ("direct_warm", "direct_reconnect", "protected"))]
        summary[server] = dict(n=len(selected), successful=len(good), errors=len(selected)-len(good))
        for metric in ("direct_warm_ms", "direct_reconnect_ms", "protected_ms", "delta_vs_warm_ms", "delta_vs_reconnect_ms"):
            summary[server][metric] = stats([r[metric] for r in good])
        summary[server]["run_p95_delta_vs_warm_ms"] = {
            str(run): stats([r["delta_vs_warm_ms"] for r in good if r["run"]==run])["p95"]
            for run in range(args.runs)}
    write_json(output / "summary.json", summary)
    lines = ["# Real local MCP stdio benchmark", "",
        "Filesystem, SQLite and Git are real external server packages. All operations are local reads of synthetic data.",
        "True stdio client-to-gateway and gateway-to-upstream transport. No user approval is required by this isolated benchmark policy.",
        "Gateway reuses local upstream connections. Compare warm direct calls; fresh-process direct calls are a separate lifecycle reference.",
        "Reconnect timing includes initialization, tool call, and cleanup. Gateway startup/discovery is recorded separately.", "",
        "| Server | Successful / triples | Warm direct p95 ms | Reconnect direct p95 ms | Protected p95 ms | Paired overhead vs warm p95 ms | Paired overhead vs reconnect p95 ms |",
        "|---|---|---|---|---|---|---|"]
    for server, s in summary.items():
        values = [s[m]["p95"] for m in ("direct_warm_ms", "direct_reconnect_ms", "protected_ms", "delta_vs_warm_ms", "delta_vs_reconnect_ms")]
        lines.append(f"| {server} | {s['successful']}/{s['n']} | " + " | ".join(str(v) for v in values) + " |")
    lines += ["", "Small-sample integration baseline, not a capacity/load test or cross-platform guarantee. No remote calls or emails.",
              "Do not compare these full-transport values with warmed minimizer-only targets."]
    (output / "report.md").write_text("\n".join(lines)+"\n", encoding="utf-8")
    print(f"Real MCP evaluation complete: {output / 'report.md'}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--fs-script", type=Path, required=True)
    parser.add_argument("--sqlite-exe", type=Path, required=True)
    parser.add_argument("--git-exe", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--iterations", type=int, default=5)
    args = parser.parse_args()
    if min(args.runs, args.iterations) < 1:
        parser.error("Counts must be positive")
    asyncio.run(main(args))
