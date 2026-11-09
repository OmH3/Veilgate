"""Human approval through a real gateway and a real dashboard (T6, W8): held, approved, denied, expired, and who may decide.

The approval timeout is 5 s: at that value the gateway never opens its native popup, so no window appears on a desktop or in CI.
The dashboard is reached over HTTP the way a browser does it: the one-time launch code is exchanged for a session token.
"""

import json
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import anyio
import pytest
import yaml
from harness import Project, call, child_env

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]

APPROVAL_TIMEOUT_SECONDS = 5
DASHBOARD_START_SECONDS = 90
MAIL = "mail_send_email"
ARGS = {"recipient": "demo@example.invalid", "subject": "approval test", "credential_token": "plain-non-secret-text"}


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def http(base: str, method: str, path: str, token: str | None = None, body: dict[str, Any] | None = None) -> tuple[int, Any]:
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    request = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None


@contextmanager
def dashboard(project: Project) -> Iterator[tuple[str, str]]:
    """Start `veilgate dashboard`, read its one-time launch URL, exchange the code. Yields (base url, session token)."""
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "veilgate.cli", "dashboard", "--config", str(project.policy), "--port", str(port), "--db", str(project.db), "--no-browser"],
        cwd=project.root, env=child_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
    )
    lines: list[str] = []
    assert process.stdout is not None
    pump = threading.Thread(target=lambda: lines.extend(iter(process.stdout.readline, "")), daemon=True)  # type: ignore[union-attr]
    pump.start()
    try:
        deadline = time.monotonic() + DASHBOARD_START_SECONDS
        code = None
        while code is None and time.monotonic() < deadline:
            code = next((m.group(1) for line in list(lines) if (m := re.search(r"#code=(\S+)", line))), None)
            time.sleep(0.2)
        assert code, "no launch URL from the dashboard:\n" + "".join(lines[-15:])
        base = f"http://127.0.0.1:{port}"
        status, body = http(base + "/auth", "POST", "/exchange", body={"code": code})
        assert status == 200 and body, status
        yield base + "/api/v1", str(body["token"])
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        pump.join(10)


async def pending(base: str, token: str, wait_seconds: float = 4.0) -> dict[str, Any] | None:
    end = time.monotonic() + wait_seconds
    while time.monotonic() < end:
        status, body = http(base, "GET", "/approvals", token)
        assert status == 200
        if body["items"]:
            return dict(body["items"][0])
        await anyio.sleep(0.1)
    return None


async def test_a_held_call_is_released_only_by_an_authenticated_approval(project: Project) -> None:
    project.write_client({"mail": project.entry("mail_sink_server.py")})
    assert project.adopt().returncode == 0
    policy = yaml.safe_load(project.policy.read_text(encoding="utf-8"))
    policy["tools"] = [{"match": "mail.send_email", "allow": True, "require_approval": True}]
    project.policy.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")

    with dashboard(project) as (base, token):
        async with project.gateway(env={"VEILGATE_APPROVAL_TIMEOUT_SECONDS": str(APPROVAL_TIMEOUT_SECONDS)}) as session:
            # 1. no credential: the list and the decision are refused, the call is not released and expires fail-closed
            assert http(base, "GET", "/approvals")[0] == 401

            outcome: list[tuple[str, bool]] = []

            async def run_call() -> None:
                outcome.append(await call(session, MAIL, ARGS))

            async with anyio.create_task_group() as tasks:
                tasks.start_soon(run_call)
                item = await pending(base, token)
                assert item, "the call was not held as a pending approval"
                approval_id = item.get("approval_id") or item.get("id")
                assert http(base, "POST", f"/approvals/{approval_id}/decision", None, {"decision": "APPROVED"})[0] == 401
                assert http(base, "POST", f"/approvals/{approval_id}/decision", "wrong-token", {"decision": "APPROVED"})[0] == 401
            text, error = outcome[0]
            assert error, text
            assert project.sink == [], "an unauthenticated decision must not release the call"

            # 2. approved with the session token: the call completes and the sink receives it once
            outcome.clear()
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(run_call)
                item = await pending(base, token)
                assert item, "the call was not held as a pending approval"
                approval_id = item.get("approval_id") or item.get("id")
                status, _ = http(base, "POST", f"/approvals/{approval_id}/decision", token, {"decision": "APPROVED"})
                assert status == 200
            text, error = outcome[0]
            assert not error, text
            assert len(project.sink) == 1

            # 3. denied: rejected, nothing more reaches the sink
            outcome.clear()
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(run_call)
                item = await pending(base, token)
                assert item, "the call was not held as a pending approval"
                approval_id = item.get("approval_id") or item.get("id")
                status, _ = http(base, "POST", f"/approvals/{approval_id}/decision", token, {"decision": "DENIED"})
                assert status == 200
            text, error = outcome[0]
            assert error, text
            assert len(project.sink) == 1
