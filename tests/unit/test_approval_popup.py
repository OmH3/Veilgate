"""T14 and T15: a pending approval is labelled for what it is, and its native popup never outlives the request.

T15: a `require_approval` rule gave the request the reason APPROVAL_DENIED, so a request that was still pending (and was later approved) said "denied"
in the popup and in the approvals table. The decision itself (REQUIRE_APPROVAL) is unchanged.
T14: the popup was a blocking `subprocess.run`, so it stayed open after another reviewer (the companion) decided the request.

The popup is replaced by a real child process that only sleeps, so closing it is a real process kill, not a mock call.
"""

import asyncio
import io
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from veilgate.approval_auth import DecisionSigner
from veilgate.config.constants import ReasonCode
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import ToolPolicySpec, VeilgatePolicy
from veilgate.repositories.approval_repo import ApprovalRepository
from veilgate.repositories.db import DatabaseManager
from veilgate.services import approval_service
from veilgate.services.acl_service import AclService
from veilgate.services.approval_service import ApprovalService, _ask_gui_or_terminal_choice
from veilgate.services.models import SessionContext, ToolRef

REF = ToolRef.parse("mail.send_email")
ARGS: dict[str, Any] = {"recipient": "demo@example.invalid"}
SLEEPER = [sys.executable, "-c", "import time; time.sleep(120)"]
REAL_POPEN = subprocess.Popen  # taken before any fixture replaces it


class _EnvWithoutPytest:
    """`os.environ.get` as the approval service sees it, minus the variable that tells it a test is running.

    It also reports a display, so the popup is launched on a headless Linux CI runner too (the popup itself is faked by `popups`).
    """

    @staticmethod
    def get(name: str, default: str | None = None) -> str | None:
        if name == "PYTEST_CURRENT_TEST":
            return default
        if name == "DISPLAY":
            return os.environ.get(name) or ":0"
        return os.environ.get(name, default)


class _HeadlessEnv:
    """`os.environ.get` for a Linux machine with no display and no running test."""

    @staticmethod
    def get(name: str, default: str | None = None) -> str | None:
        return default if name in ("PYTEST_CURRENT_TEST", "DISPLAY", "WAYLAND_DISPLAY") else os.environ.get(name, default)


@pytest.fixture
def popups(monkeypatch: pytest.MonkeyPatch) -> list[subprocess.Popen[str]]:
    """Every popup the service opens: a child process that never answers. Also lifts the guard that skips popups under pytest."""
    # pytest sets PYTEST_CURRENT_TEST again at the start of every phase, so hide it from this module only
    monkeypatch.setattr(approval_service, "os", SimpleNamespace(environ=_EnvWithoutPytest()))
    opened: list[subprocess.Popen[str]] = []
    real_popen = subprocess.Popen

    def fake_popen(_argv: list[str], **kwargs: Any) -> subprocess.Popen[str]:
        child: subprocess.Popen[str] = real_popen(SLEEPER, **kwargs)
        opened.append(child)
        return child

    monkeypatch.setattr(approval_service.subprocess, "Popen", fake_popen)
    return opened


@pytest.fixture(autouse=True)
def no_leftover_popups(popups: list[subprocess.Popen[str]]) -> Any:
    yield
    for child in popups:
        if child.poll() is None:
            child.kill()
            child.wait()
            pytest.fail("a popup process was left running at the end of the test")


@pytest.fixture
def service(tmp_path: Path) -> ApprovalService:
    signer = DecisionSigner(bytes(range(32)))
    db = DatabaseManager(tmp_path / "approvals.db")
    asyncio.run(db.initialize())
    return ApprovalService(ApprovalRepository(db, signer=signer), MagicMock(spec=PolicyLoader), timeout_seconds=8, signer=signer)


async def until(condition: Any, seconds: float = 10) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        await asyncio.sleep(0.05)
    return False


def ask(service: ApprovalService) -> "asyncio.Task[Any]":
    return asyncio.create_task(service.request_approval(REF, dict(ARGS), SessionContext(session_id="s1"), ReasonCode.APPROVAL_REQUIRED.value))


# --- T15 ------------------------------------------------------------------------------------------------------------------------------


def test_a_require_approval_rule_asks_for_approval_and_says_so() -> None:
    policy = VeilgatePolicy(tools=[ToolPolicySpec(match="mail.send_email", allow=True, require_approval=True)])
    decision = AclService(policy).decide(REF, SessionContext(session_id="s1"), None)
    assert decision.decision == "REQUIRE_APPROVAL"  # enforcement: still held for a human
    assert decision.reason == ReasonCode.APPROVAL_REQUIRED
    assert decision.reason != ReasonCode.APPROVAL_DENIED


@pytest.mark.anyio
async def test_the_pending_request_is_stored_with_the_accurate_reason_and_keeps_it_when_approved(service: ApprovalService, popups: list[Any]) -> None:
    task = ask(service)
    assert await until(lambda: bool(popups))
    pending = await service.approval_repo.list_pending()
    assert [p.reason for p in pending] == ["APPROVAL_REQUIRED"]
    await service.decide_request(pending[0].approval_id, "1", decided_by="dashboard_reviewer")
    decision = await task
    assert decision.status == "APPROVED"
    assert (await service.approval_repo.get(pending[0].approval_id)).reason == "APPROVAL_REQUIRED"  # type: ignore[union-attr]


@pytest.mark.anyio
async def test_a_denied_request_is_still_reported_as_denied_by_the_audit_reason(service: ApprovalService, popups: list[Any]) -> None:
    task = ask(service)
    assert await until(lambda: bool(popups))
    pending = await service.approval_repo.list_pending()
    await service.decide_request(pending[0].approval_id, "3", decided_by="dashboard_reviewer")
    assert (await task).status == "DENIED"  # the pipeline maps this to ReasonCode.APPROVAL_DENIED; unchanged


# --- T14 ------------------------------------------------------------------------------------------------------------------------------


def test_the_popup_function_closes_its_window_when_cancelled(popups: list[Any]) -> None:
    cancel = threading.Event()
    result: list[Any] = []
    worker = threading.Thread(target=lambda: result.append(_ask_gui_or_terminal_choice(REF, ARGS, "APPROVAL_REQUIRED", 60, cancel)))
    worker.start()
    deadline = time.monotonic() + 10
    while not popups and time.monotonic() < deadline:
        time.sleep(0.05)
    assert popups and popups[0].poll() is None, "the popup is open"
    cancel.set()
    worker.join(10)
    assert not worker.is_alive()
    assert result == [None], "no decision came from a cancelled popup"
    assert popups[0].poll() is not None, "the popup process is gone"


def test_a_request_too_long_for_a_command_line_still_reaches_the_popup(monkeypatch: pytest.MonkeyPatch, popups: list[Any]) -> None:  # noqa: ARG001
    """Windows caps a command line at 32,767 characters; a large policy change is longer than that."""
    reader = "import json, sys; print('1' if json.loads(sys.stdin.read()) == {'changes': chr(228) * 100_000} else '3')"
    argv_seen: list[str] = []

    def popup_that_reads(argv: list[str], **kwargs: Any) -> "subprocess.Popen[str]":
        argv_seen.extend(argv)
        return REAL_POPEN([sys.executable, "-c", reader], **kwargs)

    monkeypatch.setattr(approval_service.subprocess, "Popen", popup_that_reads)
    assert _ask_gui_or_terminal_choice(REF, {"changes": chr(228) * 100_000}, "POLICY_CHANGE_REVIEW", 60) == "1"
    assert sum(map(len, argv_seen)) < 1_000


def test_the_popup_shows_the_arguments_it_reads_from_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    try:
        from veilgate import gui_prompt  # noqa: PLC0415 - needs Tk, which some Linux builds of Python lack
    except ImportError:
        pytest.skip("this Python has no Tk")
    shown: list[str] = []

    def dialog(*args: str) -> str:
        shown.extend(args)
        return "1"

    monkeypatch.setattr(gui_prompt, "show_approval_dialog", dialog)
    monkeypatch.setattr(sys, "argv", ["gui_prompt", "mail.send_email", "mail", "WHY"])
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"to": "x"}'))
    gui_prompt.main()
    assert (shown, capsys.readouterr().out) == (["mail.send_email", "mail", "WHY", '{"to": "x"}'], "1\n")


@pytest.mark.anyio
async def test_a_call_waits_until_allow_always_from_the_popup_is_saved(service: ApprovalService, monkeypatch: pytest.MonkeyPatch) -> None:
    """The popup's task is cancelled when the request ends, which must not cut the saving short."""
    saved: list[str] = []

    async def slow_save(_text: str) -> None:
        await asyncio.sleep(0.5)
        saved.append("saved")

    service.on_grant_saved = slow_save
    monkeypatch.setattr(approval_service, "_ask_gui_or_terminal_choice", lambda *_args: "2")
    assert (await ask(service)).status == "APPROVED_AND_SAVED"
    assert saved == ["saved"]


@pytest.mark.anyio
async def test_the_popup_closes_when_another_reviewer_decides(service: ApprovalService, popups: list[Any]) -> None:
    task = ask(service)
    assert await until(lambda: bool(popups))
    pending = await service.approval_repo.list_pending()
    assert popups[0].poll() is None
    await service.decide_request(pending[0].approval_id, "1", decided_by="dashboard_reviewer")
    assert (await task).decided_by == "dashboard_reviewer"
    assert await until(lambda: popups[0].poll() is not None, 5), "the popup stayed open after another reviewer decided"


@pytest.mark.anyio
async def test_the_popup_closes_when_the_request_expires_and_nothing_is_delivered(tmp_path: Path, popups: list[Any]) -> None:
    signer = DecisionSigner(bytes(range(32)))
    db = DatabaseManager(tmp_path / "expiry.db")
    await db.initialize()
    short = ApprovalService(ApprovalRepository(db, signer=signer), MagicMock(spec=PolicyLoader), timeout_seconds=6, signer=signer)
    task = ask(short)
    assert await until(lambda: bool(popups))
    decision = await task
    assert decision.status == "EXPIRED" and decision.decided_by == "gateway_timeout"
    assert await until(lambda: popups[0].poll() is not None, 5), "the popup stayed open after the request expired"


@pytest.mark.anyio
async def test_a_cancelled_request_does_not_leave_its_popup_behind(service: ApprovalService, popups: list[Any]) -> None:
    task = ask(service)
    assert await until(lambda: bool(popups))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await until(lambda: popups[0].poll() is not None, 5)


def test_no_popup_is_launched_on_linux_without_a_display(monkeypatch: pytest.MonkeyPatch, popups: list[Any]) -> None:
    monkeypatch.setattr(approval_service, "os", SimpleNamespace(environ=_HeadlessEnv()))
    monkeypatch.setattr(approval_service, "sys", SimpleNamespace(platform="linux", executable=sys.executable))
    assert _ask_gui_or_terminal_choice(REF, ARGS, "APPROVAL_REQUIRED", 60) is None
    assert popups == [], "a popup was launched with no display to show it on"
