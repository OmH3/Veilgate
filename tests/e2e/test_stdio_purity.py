"""End-to-End Test for MCP Stdio Transport Purity.

Asserts that when the Veilgate Gateway server runs in standard stdio mode:
1. Every single line emitted to stdout is a 100% valid, parseable JSON-RPC frame.
2. Zero application logs, debug messages, warnings, or stray prints leak to stdout.
3. All structured operational and security logging is routed strictly to stderr.

Bounded and self-cleaning (tracked as T18, W9, 2026-11-05):
- The gateway's stderr is drained by a thread while it runs. It used to be read only at the end; a pipe holds about 4 KB, the startup banner is
  box-drawing characters (3 bytes each in UTF-8) and a fastmcp "update available" box tipped it over, so the gateway blocked writing a log line
  and the test waited for its answer forever (a full `pytest tests` never finished).
- Every read from the gateway has a time limit (it takes 8 to 18 s to answer the first request here), and the process is always killed and reaped.
- The gateway never touches the real OS keyring: its approval key goes to a key file in tmp_path (the fixture in tests/conftest.py only stubs the
  keyring inside the pytest process; a child process would have reached, and created an entry in, the real credential store).
"""

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import IO

import pytest
import yaml

READ_TIMEOUT_SECONDS = 90.0
EXIT_TIMEOUT_SECONDS = 10.0


def read_line(stream: IO[str], what: str, stderr_lines: list[str]) -> str:
    """One line from the gateway's stdout, or fail with the tail of its stderr when it does not answer in time."""
    box: list[str] = []
    reader = threading.Thread(target=lambda: box.append(stream.readline()), daemon=True)
    reader.start()
    reader.join(READ_TIMEOUT_SECONDS)
    if not box:
        tail = "".join(stderr_lines[-15:])
        pytest.fail(f"No {what} from the gateway within {READ_TIMEOUT_SECONDS:.0f} s. Its stderr ends with:\n{tail}")
    assert box[0], f"Gateway closed stdout without sending {what}"
    return box[0]


@pytest.mark.e2e
def test_stdio_transport_purity(tmp_path: Path) -> None:
    """Spawn veilgate gateway via stdio and verify zero log leakage to stdout."""
    db_file = tmp_path / "veilgate_purity.db"
    policy_file = tmp_path / "policy.yaml"

    # Write minimal policy with search diet mode enabled
    policy_data = {
        "version": "1",
        "extends": "minimal",
        "default_tool_allow": True,
        "upstreams": [],
        "diet": {
            "mode": "search",
        },
    }
    with open(policy_file, "w", encoding="utf-8") as f:
        yaml.safe_dump(policy_data, f)

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["VEILGATE_DB_PATH"] = str(db_file.resolve())
    env["PYTHON_KEYRING_BACKEND"] = "keyring.backends.fail.Keyring"  # no real keyring in the child: the approval key goes to the key file the fixture set

    cmd = [
        sys.executable,
        "-m",
        "veilgate.cli",
        "run",
        "--config",
        str(policy_file.resolve()),
        "--transport",
        "stdio",
    ]

    process = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
        bufsize=1,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None

    stderr_lines: list[str] = []
    stderr_pump = threading.Thread(target=lambda: stderr_lines.extend(iter(process.stderr.readline, "")), daemon=True)  # type: ignore[union-attr]
    stderr_pump.start()

    try:
        # 1. Send MCP initialize JSON-RPC request
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {
                    "name": "purity-tester",
                    "version": "1.0.0",
                },
            },
        }
        process.stdin.write(json.dumps(init_req) + "\n")
        process.stdin.flush()

        # 2. Read first response line from stdout
        init_response_raw = read_line(process.stdout, "initialize response", stderr_lines)

        # Purity check: must parse as valid JSON
        init_response = json.loads(init_response_raw.strip())
        assert init_response.get("jsonrpc") == "2.0"
        assert init_response.get("id") == 1
        assert "result" in init_response
        assert "serverInfo" in init_response["result"]
        assert init_response["result"]["serverInfo"]["name"] == "Veilgate"

        # 3. Send initialized notification
        notif = {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }
        process.stdin.write(json.dumps(notif) + "\n")
        process.stdin.flush()

        # 4. Send tools/list request
        list_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        }
        process.stdin.write(json.dumps(list_req) + "\n")
        process.stdin.flush()

        # 5. Read tools/list response line
        list_response_raw = read_line(process.stdout, "tools/list response", stderr_lines)

        # Purity check: must parse as valid JSON
        list_response = json.loads(list_response_raw.strip())
        assert list_response.get("jsonrpc") == "2.0"
        assert list_response.get("id") == 2
        assert "result" in list_response
        assert "tools" in list_response["result"]

        # Meta-tools veilgate_search_tools and veilgate_expand should be present
        tool_names = [t["name"] for t in list_response["result"]["tools"]]
        assert "veilgate_search_tools" in tool_names
        assert "veilgate_expand" in tool_names

        # 6. Send tools/call request for veilgate_search_tools
        call_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "veilgate_search_tools",
                "arguments": {"query": "invoice"},
            },
        }
        process.stdin.write(json.dumps(call_req) + "\n")
        process.stdin.flush()

        # Read tools/call response line
        call_response_raw = read_line(process.stdout, "tools/call response", stderr_lines)

        # Purity check: must parse as valid JSON
        call_response = json.loads(call_response_raw.strip())
        assert call_response.get("jsonrpc") == "2.0"
        assert call_response.get("id") == 3
        assert "result" in call_response
        assert "content" in call_response["result"]

    finally:
        # Graceful shutdown: close stdin, ask it to stop, and always end with a dead, reaped process (never a leftover gateway)
        try:
            if not process.stdin.closed:
                process.stdin.close()
        except OSError:
            pass
        process.terminate()
        try:
            process.wait(timeout=EXIT_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=EXIT_TIMEOUT_SECONDS)
        stderr_pump.join(EXIT_TIMEOUT_SECONDS)

    # 6. Strict Assertion: Every single non-empty line received on stdout was valid JSON
    stdout_rem = process.stdout.read()
    if stdout_rem:
        for line in stdout_rem.strip().splitlines():
            line_str = line.strip()
            if line_str:
                # Will raise ValueError if any stray log leaked into stdout
                parsed = json.loads(line_str)
                assert "jsonrpc" in parsed or "method" in parsed

    # 7. Verification that logging took place on stderr, not stdout
    stderr_rem = "".join(stderr_lines)
    assert stderr_rem, "Expected structured logs on stderr during gateway startup and execution"
    assert "veilgate" in stderr_rem.lower()

    # 8. The gateway kept its approval key in the test's own key file: it never used (or wrote to) the real keyring
    assert Path(env["VEILGATE_APPROVAL_KEY_FILE"]).exists()
