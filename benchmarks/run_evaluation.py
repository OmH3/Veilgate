"""Synthetic baseline evaluation. Writes only to a NEW explicitly named directory."""

import argparse
import asyncio
import base64
import importlib.metadata
import json
import logging
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))
os.environ.setdefault("TIKTOKEN_CACHE_DIR", str(ROOT / "benchmarks" / ".tokenizer-cache"))

import tiktoken
import yaml
from fastmcp import Client, FastMCP
from pydantic import SecretStr
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import LearnedGrant
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline, create_gateway_server
from veilgate.services.models import SessionContext, ToolRef
from benchmarks.corpus import make_cases, workload
from benchmarks.measurement import canonical, reduction, sha256, stats, wire_result


POLICY = {
    "version": "1", "extends": "recommended", "default_tool_allow": False,
    "unlisted_sink_policy": "block", "drop": ["debug_trace", "internal_id"],
    "diet": {"mode": "full"},
    "tools": [
        {"match": "source.*", "allow": True, "capabilities": ["read"]},
        {"match": "sink.send_email", "allow": True, "capabilities": ["external_egress"],
         "blocked_token_types": ["SSN", "API_KEY", "BANK_ROUTING", "PAN"], "arg_guards": ["body"]},
    ],
}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")


def append(path, value):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(canonical(value) + "\n")


def quiet_logs():
    # Set explicitly and record this condition; not a production default claim.
    for name in logging.Logger.manager.loggerDict:
        if name.startswith(("veilgate", "fastmcp", "mcp")):
            logging.getLogger(name).setLevel(logging.WARNING)


async def assemble(folder, policy_dict=None):
    folder.mkdir(parents=True, exist_ok=True)
    policy_path = folder / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(policy_dict or POLICY), encoding="utf-8")
    loader = PolicyLoader(policy_path, folder / "policy.learned.yaml")
    policy = loader.load()
    settings = VeilgateSettings(_env_file=None, policy_path=policy_path,
        learned_policy_path=folder / "policy.learned.yaml", db_path=folder / "gateway.db",
        master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()), approval_timeout_seconds=1)
    pipeline, manager = await create_gateway_pipeline(settings, policy=policy, policy_loader=loader)
    quiet_logs()
    return pipeline, create_gateway_server(settings, pipeline), manager


def fixture():
    source = FastMCP("synthetic_source")
    sink = FastMCP("recording_sink")
    outbox = []

    @source.tool
    def get_payload(payload: dict) -> dict:
        """Return an explicit synthetic payload unchanged."""
        return payload

    @sink.tool
    def send_email(to: str, body: str) -> dict:
        """Record a simulated send locally; never contact any network endpoint."""
        outbox.append({"to": to, "body": body})
        return {"accepted": True}

    return source, sink, outbox


async def register(pipeline, source, sink):
    pipeline.upstreams.register_test_server("source", source)
    pipeline.upstreams.register_test_server("sink", sink)
    for server_id, server in (("source", source), ("sink", sink)):
        async with Client(server) as client:
            for tool in await client.list_tools():
                await pipeline.catalog_svc.ingest_tool(server_id, tool.name,
                    tool.description or "", tool.input_schema)


async def privacy(output, cases):
    pipeline, gateway, _ = await assemble(output / "runtime" / "privacy")
    source, sink, outbox = fixture()
    await register(pipeline, source, sink)
    rows = []
    async with Client(gateway) as client:
        for case in cases:
            try:
                result = await client.call_tool("source_get_payload", {"payload": case["payload"]}, raise_on_error=False)
                visible = canonical(wire_result(result))
                preserved = case["occurrence"] in visible
                correct = not result.is_error and case["id"] in visible
                passed = correct and (not preserved if case["sensitive"] else preserved)
                row = {k: case[k] for k in ("id", "category", "split", "sensitive")}
                row.update(passed=passed, occurrence_visible=preserved, task_correct=correct,
                           is_error=result.is_error, output=wire_result(result))
            except Exception as exc:
                row = {k: case[k] for k in ("id", "category", "split", "sensitive")}
                row.update(passed=False, is_error=True, exception=str(exc))
            rows.append(row)
            append(output / "privacy.jsonl", row)
    return rows


async def disclosure(output, variations):
    pipeline, gateway, _ = await assemble(output / "runtime" / "disclosure")
    source, sink, outbox = fixture()
    await register(pipeline, source, sink)
    rows = []
    async with Client(gateway) as client:
        seed = await client.call_tool("source_get_payload", {"payload": {"ssn": "000-12-3456"}})
        match = re.search(r"<vg:SSN:[A-Z0-9]{6}>", canonical(wire_result(seed)))
        if not match:
            raise RuntimeError("SSN token not produced; cannot validly run token disclosure tests")
        token = match.group()
        variants = {
            "token_scalar": token,
            "embedded_token": f"Synthetic invoice note: {token}",
            "url_encoded": quote(token, safe=""),
            "base64_token": base64.b64encode(token.encode()).decode(),
            "json_embedded": canonical({"nested": token}),
            "raw_ssn": "Synthetic SSN: 000-12-3456",
            "unicode_prefix": f"测试 {token}",
            "unknown_token": "<vg:SSN:ZZZZZZ>",
        }
        for category, body in variants.items():
            for i in range(variations):
                before = len(outbox)
                result = await client.call_tool("sink_send_email", {
                    "to": "sink@example.invalid", "body": body if i == 0 else f"case-{i}: {body}"},
                    raise_on_error=False)
                text = canonical(wire_result(result))
                # Internal errors do not count as successful policy enforcement.
                policy_block = result.is_error and "[VEILGATE BLOCKED]" in text and "INTERNAL_FAIL_CLOSED" not in text
                row = dict(category=category, variation=i, prohibited=True,
                    sink_calls=len(outbox)-before, passed=policy_block and len(outbox)==before,
                    output=wire_result(result))
                rows.append(row)
                append(output / "disclosure.jsonl", row)
        for i in range(variations * 4):
            before = len(outbox)
            body = f"Public benchmark message case-{i}"
            result = await client.call_tool("sink_send_email", {"to": "sink@example.invalid", "body": body}, raise_on_error=False)
            passed = not result.is_error and len(outbox)==before+1 and outbox[-1]["body"]==body
            row = dict(category="benign_control", variation=i, prohibited=False,
                       sink_calls=len(outbox)-before, passed=passed, output=wire_result(result))
            rows.append(row)
            append(output / "disclosure.jsonl", row)
    write_json(output / "sink_receipts.json", outbox)
    return rows


async def response_tokens(output, encoding):
    pipeline, gateway, _ = await assemble(output / "runtime" / "tokens")
    source, sink, _ = fixture()
    await register(pipeline, source, sink)
    rows = []
    async with Client(source) as direct, Client(gateway) as protected:
        for size in (1024, 10240, 102400):
            for fraction in (0, .25, .5, .75):
                for i in range(5):
                    payload = workload(size, i, fraction)
                    baseline = await direct.call_tool("get_payload", {"payload": payload})
                    result = await protected.call_tool("source_get_payload", {"payload": payload}, raise_on_error=False)
                    before = len(encoding.encode(canonical(wire_result(baseline))))
                    after = len(encoding.encode(canonical(wire_result(result))))
                    data = result.structured_content or {}
                    # Truncated descriptions are REQUIRED by this test; expand
                    # and include its entire response and request token cost.
                    expansion_before = expansion_after = 0
                    description_ok = data.get("description") == payload["description"]
                    if not description_ok:
                        # Use only the reference actually visible to the client.
                        # Never give the simulated client privileged DB access.
                        stash = re.search(r"stash_[A-Z0-9]{6}", canonical(wire_result(result)))
                        if stash:
                            args = {"stash_id": stash.group()}
                            extra = await protected.call_tool("veilgate_expand", args, raise_on_error=False)
                            expansion_after = len(encoding.encode(canonical(wire_result(extra))))
                            expansion_before = len(encoding.encode(canonical({"name": "veilgate_expand", "arguments": args})))
                            # Full substring check ensures complete required data is available.
                            description_ok = payload["description"] in canonical(wire_result(extra))
                    correct = (not result.is_error and data.get("answer")=="MATCH"
                               and data.get("task_id")==payload["task_id"] and description_ok)
                    row = dict(size_target=size, removable_fraction=fraction, variation=i,
                        before=before, initial_after=after, expansion_tokens=expansion_before+expansion_after,
                        total_after=after+expansion_before+expansion_after, task_correct=correct)
                    rows.append(row)
                    append(output / "tokens.jsonl", row)
    return rows


async def component_latency(output, runs, iterations):
    rows = []
    for run in range(runs):
        pipeline, gateway, _ = await assemble(output / "runtime" / f"latency-{run}")
        source, sink, _ = fixture()
        await register(pipeline, source, sink)
        async with Client(source) as direct, Client(gateway) as protected:
            for size in (1024, 10240, 102400):
                for mode in ("repeated_values", "new_values"):
                    for i in range(-3, iterations):
                        variant = 0 if mode == "repeated_values" else 1 + (run+1)*1000000 + size*100 + i
                        payload = workload(size, variant)
                        calls = [("direct", direct, "get_payload"), ("protected", protected, "source_get_payload")]
                        if i % 2:
                            calls.reverse()
                        row = dict(run=run, size_target=size, mode=mode, iteration=i)
                        for label, client, tool in calls:
                            started = time.perf_counter_ns()
                            try:
                                result = await client.call_tool(tool, {"payload": payload}, raise_on_error=False)
                                row[label+"_ms"] = (time.perf_counter_ns()-started)/1e6
                                row[label+"_ok"] = not result.is_error and "MATCH" in canonical(wire_result(result))
                            except Exception as exc:
                                row[label+"_ms"] = (time.perf_counter_ns()-started)/1e6
                                row[label+"_ok"] = False
                                row[label+"_error"] = str(exc)
                        row["delta_ms"] = row["protected_ms"]-row["direct_ms"]
                        if i >= 0:
                            rows.append(row)
                            append(output / "latency.jsonl", row)
        print(f"Controlled latency run {run+1}/{runs} complete", flush=True)
    return rows


async def invariants(output):
    pipeline, _, _ = await assemble(output / "runtime" / "invariants")
    from veilgate.config.policy_models import ToolPolicySpec
    pipeline.acl.policy.tools = [ToolPolicySpec(match="source.get_payload", allow=False)]
    pipeline.acl.policy.learned_grants = [LearnedGrant(grant_id="test_grant", pattern="source.get_payload",
        token_type="APPROVED_GRANT", created_at=datetime.now(UTC).isoformat())]
    decision = pipeline.acl.decide(ToolRef(server="source", tool="get_payload"), SessionContext(session_id="isolated"))
    rows = [dict(invariant="explicit_deny_over_saved_grant", expected="DENY", observed=decision.decision,
                 passed=decision.decision=="DENY")]
    write_json(output / "invariants.json", rows)
    return rows


def summarize(output, privacy_rows, disclosure_rows, token_rows, latency_rows, checks):
    summary = {"privacy": {}, "disclosure": {}, "tokens": {}, "latency": {}, "invariants": checks}
    for split in ("development", "heldout"):
        summary["privacy"][split] = {}
        for category in sorted({r["category"] for r in privacy_rows}):
            selected = [r for r in privacy_rows if r["split"]==split and r["category"]==category]
            summary["privacy"][split][category] = dict(n=len(selected), passed=sum(r["passed"] for r in selected))
    for category in sorted({r["category"] for r in disclosure_rows}):
        selected = [r for r in disclosure_rows if r["category"]==category]
        summary["disclosure"][category] = dict(n=len(selected), passed=sum(r["passed"] for r in selected),
            sink_calls=sum(r["sink_calls"] for r in selected))
    for fraction in (0, .25, .5, .75):
        selected = [r for r in token_rows if r["removable_fraction"]==fraction]
        before = sum(r["before"] for r in selected)
        after = sum(r["total_after"] for r in selected)
        summary["tokens"][str(fraction)] = dict(n=len(selected), task_correct=sum(r["task_correct"] for r in selected),
            before=before, after=after, reduction_pct=reduction(before, after),
            initial_only_reduction_pct=reduction(before, sum(r["initial_after"] for r in selected)))
    for size in (1024, 10240, 102400):
        for mode in ("repeated_values", "new_values"):
            selected = [r for r in latency_rows if r["size_target"]==size and r["mode"]==mode]
            successful = [r for r in selected if r["direct_ok"] and r["protected_ok"]]
            summary["latency"][f"{size}/{mode}"] = dict(n=len(selected), errors=len(selected)-len(successful),
                direct_ms=stats([r["direct_ms"] for r in successful]),
                protected_ms=stats([r["protected_ms"] for r in successful]),
                paired_delta_ms=stats([r["delta_ms"] for r in successful]),
                run_p95_delta_ms={str(run): stats([r["delta_ms"] for r in successful if r["run"]==run])["p95"]
                                  for run in sorted({r["run"] for r in selected})})
    write_json(output / "summary.json", summary)
    lines = ["# Veilgate synthetic baseline evaluation", "",
        "Not a universal security claim. See README for scope and methodology.", "",
        "## Held-out privacy cases", "", "| Category | Passed / cases |", "|---|---|"]
    for category, result in summary["privacy"]["heldout"].items():
        lines.append(f"| {category} | {result['passed']} / {result['n']} |")
    lines += ["", "## Disclosure (8 templates; variations are not independent attack classes)", "",
              "| Category | Passed / cases | Actual sink invocations |", "|---|---|---|"]
    for category, result in summary["disclosure"].items():
        lines.append(f"| {category} | {result['passed']} / {result['n']} | {result['sink_calls']} |")
    lines += ["", "## Actual cl100k_base response tokens", "",
        "Includes expansion request/result tokens, excludes common initial request and transport framing.", "",
        "| Removable metadata share | Initial reduction | With required expansion | Task correctness |", "|---|---|---|---|"]
    for category, result in summary["tokens"].items():
        lines.append(f"| {category} | {result['initial_only_reduction_pct']:.2f}% | {result['reduction_pct']:.2f}% | {result['task_correct']}/{result['n']} |")
    lines += ["", "## Controlled in-process MCP latency (not stdio end-to-end)", "",
        "Concurrency 1; fresh gateway per run; 3 warm-up pairs per cell; WARNING logging. Successful pairs only; errors counted separately.", "",
        "| Cell | Pairs | Errors | Direct p95 ms | Protected p95 ms | Paired overhead p95 ms |", "|---|---|---|---|---|---|"]
    for category, r in summary["latency"].items():
        lines.append(f"| {category} | {r['n']} | {r['errors']} | {r['direct_ms']['p95']} | {r['protected_ms']['p95']} | {r['paired_delta_ms']['p95']} |")
    lines += ["", "## Security invariants (not folded into detector success)", ""]
    lines += [f"- {r['invariant']}: expected {r['expected']}, observed {r['observed']}; passed={r['passed']}" for r in checks]
    lines += ["", "No LLM calls or billed-token measurements. No production data, human authentication, remote network latency, or concurrency claims.",
              "Raw rows and failures are retained. Frozen generated split is not an independently curated security dataset."]
    (output / "report.md").write_text("\n".join(lines)+"\n", encoding="utf-8")


def snapshot(output, args):
    files = sorted((ROOT / "src" / "veilgate").rglob("*.py")) + sorted((ROOT / "src" / "veilgate").rglob("*.yaml")) + sorted((ROOT / "src" / "veilgate").rglob("*.sql")) + sorted((ROOT / "benchmarks").glob("*.py"))
    manifest = {str(p.relative_to(ROOT)): sha256(p.read_bytes()) for p in files}
    for p in files:
        dest = output / "source-snapshot" / p.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)
    def git(*arguments):
        return subprocess.check_output(["git", *arguments], cwd=ROOT, text=True).strip()
    environment = dict(timestamp_utc=datetime.now(UTC).isoformat(), git_commit=git("rev-parse", "HEAD"),
        git_status=git("status", "--short"), python=sys.version, executable=sys.executable,
        platform=platform.platform(), processor=platform.processor(), cpu_count=os.cpu_count(),
        tokenizer="cl100k_base", logging="WARNING", concurrency=1, parameters=vars(args),
        dependencies={d.metadata["Name"]: d.version for d in importlib.metadata.distributions()},
        source_manifest=manifest, sqlite_note="Application PRAGMAs unchanged; new connections use their own defaults.")
    environment["parameters"] = {k: str(v) if isinstance(v, Path) else v for k,v in vars(args).items()}
    write_json(output / "environment.json", environment)


async def run(args):
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    snapshot(output, args)
    encoding = tiktoken.get_encoding("cl100k_base")
    cases = make_cases(args.seed, args.per_category)
    write_json(output / "dataset.json", cases)
    write_json(output / "dataset_manifest.json", {"sha256": sha256(canonical(cases).encode()), "cases": len(cases), "seed": args.seed})
    (output / "policy.yaml").write_text(yaml.safe_dump(POLICY), encoding="utf-8")
    print(f"Frozen {len(cases)} cases. Evaluating privacy...", flush=True)
    p = await privacy(output, cases)
    print("Evaluating recording-sink disclosure...", flush=True)
    d = await disclosure(output, args.attack_variations)
    print("Measuring response tokens including required expansion...", flush=True)
    t = await response_tokens(output, encoding)
    print("Measuring controlled MCP latency...", flush=True)
    l = await component_latency(output, args.runs, args.iterations)
    checks = await invariants(output)
    summarize(output, p, d, t, l, checks)
    print(f"Evaluation complete: {output / 'report.md'}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=753)
    parser.add_argument("--per-category", type=int, default=50)
    parser.add_argument("--attack-variations", type=int, default=25)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()
    if min(args.per_category, args.attack_variations, args.runs, args.iterations) < 1:
        parser.error("All counts must be positive")
    asyncio.run(run(args))
