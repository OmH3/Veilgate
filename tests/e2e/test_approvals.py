"""Human approval through a real gateway (T6, W8): held, approved, denied, expired, and who may decide.

The approval timeout is 5 s: at that value the gateway never opens its native popup, so no window appears on a desktop or in CI.
Decisions are made the way the desktop companion makes them (`ApprovalStore`: signed with the install's approval key, which the test and the
gateway share through the key file the fixture in tests/conftest.py set). A decision written straight into SQLite carries no valid signature.
"""

import sqlite3
import time
from typing import Any

import anyio
import pytest
import yaml
from harness import Project, call

from veilgate.desktop_approvals import ApprovalStore

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]

APPROVAL_TIMEOUT_SECONDS = 5
MAIL = "mail_send_email"
ARGS = {"recipient": "demo@example.invalid", "subject": "approval test", "credential_token": "plain-non-secret-text"}


def require_approval(project: Project) -> None:
    project.write_client({"mail": project.entry("mail_sink_server.py")})
    assert project.adopt().returncode == 0
    policy = yaml.safe_load(project.policy.read_text(encoding="utf-8"))
    policy["tools"] = [{"match": "mail.send_email", "allow": True, "require_approval": True}]
    project.policy.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")


async def pending(store: ApprovalStore, wait_seconds: float = 20.0) -> dict[str, Any]:
    end = time.monotonic() + wait_seconds
    while time.monotonic() < end:
        try:
            rows = store.pending()
        except sqlite3.Error:  # the gateway has not created the approvals table yet
            rows = []
        if rows:
            return dict(rows[0])
        await anyio.sleep(0.1)
    raise AssertionError("the call was not held as a pending approval")


async def held_call(project: Project, session: Any, decide: Any) -> tuple[str, bool]:
    """Start the mail call, wait until it is pending, let `decide` act on it, and return what the call came back with."""
    outcome: list[tuple[str, bool]] = []

    async def run() -> None:
        outcome.append(await call(session, MAIL, ARGS))

    store = ApprovalStore(project.db, timeout=APPROVAL_TIMEOUT_SECONDS)
    async with anyio.create_task_group() as tasks:
        tasks.start_soon(run)
        row = await pending(store)
        assert row["reason"] == "APPROVAL_REQUIRED", row["reason"]  # T15: a pending request is not labelled as denied
        decide(store, row)
    return outcome[0]


async def test_a_held_call_is_released_only_by_a_signed_approval(project: Project) -> None:
    require_approval(project)
    async with project.gateway(env={"VEILGATE_APPROVAL_TIMEOUT_SECONDS": str(APPROVAL_TIMEOUT_SECONDS)}) as session:
        # 1. a decision written straight into SQLite has no valid signature: the call is not released
        def unsigned(_store: ApprovalStore, row: dict[str, Any]) -> None:
            with sqlite3.connect(project.db) as conn:
                conn.execute("UPDATE approvals SET status='APPROVED', decided_by='dashboard_reviewer' WHERE approval_id=?", (row["approval_id"],))

        text, error = await held_call(project, session, unsigned)
        assert error, text
        assert project.sink == [], "an unsigned decision must not release the call"

        # 2. approved with a signed decision: the call completes and the sink receives it once
        text, error = await held_call(project, session, lambda store, row: store.decide(row, "APPROVED"))
        assert not error, text
        assert len(project.sink) == 1

        # 3. denied: rejected, nothing more reaches the sink
        text, error = await held_call(project, session, lambda store, row: store.decide(row, "DENIED"))
        assert error, text
        assert len(project.sink) == 1

        # 4. nobody decides: it expires fail-closed, nothing is delivered
        outcome, expired = await call(session, MAIL, ARGS)
        assert expired, outcome
        assert len(project.sink) == 1
