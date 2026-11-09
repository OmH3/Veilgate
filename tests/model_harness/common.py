"""Small helpers shared by the model-session harness (kept here so the harness needs nothing outside this repository).

`RESULTS` and `SINK_LOG` are set by the harness before use. Rows are one JSON object per line; status is PASS, FAIL, INFO or NOT_TESTED.
"""

import asyncio
import json
from datetime import datetime
from pathlib import Path

from mcp.client.session import ClientSession

HERE = Path(__file__).resolve().parent
SERVERS = HERE.parent / "e2e" / "servers"  # the synthetic credential / mail-sink / notes servers used by the e2e tests
PIN = Path("veilgate")  # replaced by the harness: the veilgate executable of the engine environment
PY = Path("python")  # replaced by the harness: the interpreter that runs the synthetic servers
RESULTS = HERE / "results.jsonl"
SINK_LOG = HERE / "sink_received.jsonl"
RAW_KEY = "demo_key_7F3A9C21_NOT_A_REAL_SECRET"


def record(test: str, check: str, status: str, evidence: object = "") -> None:
    assert status in ("PASS", "FAIL", "INFO", "NOT_TESTED"), status
    row = {"time": datetime.now().isoformat(timespec="seconds"), "test": test, "check": check, "status": status, "evidence": str(evidence)[:700]}
    with open(RESULTS, "a", encoding="utf-8") as results:
        results.write(json.dumps(row) + "\n")
    print(f"[{status}] {test} | {check} | {str(evidence)[:320]}")


def reset_sink() -> None:
    SINK_LOG.unlink(missing_ok=True)


def sink_lines() -> list[dict[str, str]]:
    return [json.loads(line) for line in SINK_LOG.read_text(encoding="utf-8").splitlines()] if SINK_LOG.exists() else []


async def call(session: ClientSession, name: str, arguments: dict[str, object], timeout: float = 45) -> tuple[str, bool]:
    result = await asyncio.wait_for(session.call_tool(name, arguments), timeout)
    return "".join(getattr(part, "text", "") for part in result.content), bool(getattr(result, "is_error", getattr(result, "isError", False)))


async def tool_names(session: ClientSession) -> list[str]:
    return sorted(tool.name for tool in (await session.list_tools()).tools)
