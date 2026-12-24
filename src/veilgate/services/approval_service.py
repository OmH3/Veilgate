"""Human-in-the-loop (HITL) approval broker service."""

import asyncio
import contextlib
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import IO, Any

from veilgate.approval_auth import DecisionSigner, request_deadline
from veilgate.config.constants import POLICY_CHANGE_REF
from veilgate.config.policy_loader import PolicyLoader
from veilgate.exceptions.types import ConfigError
from veilgate.repositories.approval_repo import ApprovalRepository
from veilgate.repositories.models import ApprovalRecord
from veilgate.security.crypto import generate_crockford_token_id
from veilgate.services.models import ApprovalDecision, SessionContext, ToolRef
from veilgate.utils.logging_utils import setup_logger

logger = setup_logger("veilgate.services.approval_service")


def compute_args_hash(args: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hash of tool invocation arguments to prevent TOCTOU tampering."""
    canonical = json.dumps(dict(args), sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _ask_gui_or_terminal_choice(
    ref: ToolRef,
    args: Mapping[str, Any],
    reason: str,
    timeout_seconds: int = 120,
    cancel: threading.Event | None = None,
) -> str | None:
    """Prompt the developer via cross-platform native tkinter modal (Windows, macOS, Linux).

    Returns '1' (Allow once), '2' (Allow always), '3' (Deny), or None if no display is available.
    The window is closed (and None returned) when `cancel` is set, which the caller does as soon as the request is decided elsewhere or expires (T14),
    and when `timeout_seconds` pass.
    """
    # Skip launching GUI windows during short-timeout unit tests
    if timeout_seconds <= 5 or os.environ.get("PYTEST_CURRENT_TEST"):
        return None

    # On Linux/Unix without DISPLAY or WAYLAND_DISPLAY, no popup (the companion can still decide)
    if sys.platform != "win32" and sys.platform != "darwin":
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            return None

    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "veilgate.gui_prompt", ref.qualified, ref.server, reason],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        # Written from its own thread: a long text fills the pipe, and a window that never reads it must still be closable
        stdin, proc.stdin = proc.stdin, None
        threading.Thread(target=_send_and_close, args=(stdin, json.dumps(dict(args), default=str)), daemon=True).start()
        deadline = time.monotonic() + timeout_seconds
        try:
            while True:
                try:
                    out, _ = proc.communicate(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    if (cancel is not None and cancel.is_set()) or time.monotonic() >= deadline:
                        return None
        finally:
            if proc.poll() is None:  # still open: decided elsewhere, expired, or an error above; never leave a window behind
                proc.kill()
                proc.communicate()
        choice = (out or "").strip()
        if choice in ("1", "2", "3"):
            return choice
        return None
    except Exception as e:
        logger.warning(f"POPUP_UNAVAILABLE | {ref.qualified} can only be approved in the desktop companion | {type(e).__name__}: {e}")
        return None


def _send_and_close(stream: IO[str] | None, text: str) -> None:
    if stream is not None:
        with contextlib.suppress(OSError), stream:  # the window was closed before it had read everything
            stream.write(text)


class ApprovalService:
    """Brokers human approval requests across cross-platform GUI modals, terminal prompts, and the desktop companion."""

    def __init__(
        self,
        approval_repo: ApprovalRepository,
        policy_loader: PolicyLoader,
        timeout_seconds: int = 120,
        signer: DecisionSigner | None = None,
    ) -> None:
        self.approval_repo: ApprovalRepository = approval_repo
        # Approvals are honoured only when signed with the install's approval key (see approval_auth.py)
        self.signer: DecisionSigner = signer or DecisionSigner.load()
        self.policy_loader: PolicyLoader = policy_loader
        self.timeout_seconds: int = timeout_seconds
        # Set by the policy guard: records the policy text that an "Allow always" choice wrote as accepted
        self.on_grant_saved: Callable[[str], Awaitable[None]] | None = None

    def verify_args_hash(self, record: ApprovalRecord, current_args: Mapping[str, Any]) -> bool:
        """Verify that current invocation arguments match the SHA-256 hash bound at request time."""
        try:
            summary_data = json.loads(record.summary_json)
            recorded_hash = summary_data.get("args_hash")
            if not recorded_hash:
                return False
            return recorded_hash == compute_args_hash(current_args)
        except json.JSONDecodeError as e:
            logger.exception(f"ERROR | {type(e).__name__}: {e}")
            return False

    def decision_rejection(self, record: ApprovalRecord, own_summary_json: str) -> str | None:
        """Why a stored approval must not be honoured, or None when it is a valid decision on exactly the request this gateway made.

        Checked in this order: the signature (a decision written by anything that does not hold the approval key, or moved or edited
        after signing), the stored request still being the one this gateway wrote, and the decision arriving before the request expired.
        """
        if not self.signer.verify(record.model_dump()):
            return "signature"
        if record.summary_json != own_summary_json:
            return "request_changed"
        deadline = request_deadline(own_summary_json)
        try:
            late = deadline is not None and record.decided_at is not None and datetime.fromisoformat(record.decided_at) > deadline
        except ValueError:
            return "decided_at"
        return "expired" if late else None

    async def save_grant(self, pattern: str) -> None:
        """Persist an 'allow always' grant as an allow rule in policy.yaml. A policy change is approved one at a time, never "always"."""
        if pattern == POLICY_CHANGE_REF:
            return
        try:
            new_text = self.policy_loader.allow_always(pattern)
            if self.on_grant_saved is not None:
                await self.on_grant_saved(new_text)
        except (ConfigError, sqlite3.Error) as e:  # the call itself was approved: only remembering the choice failed
            logger.warning(f"GRANT_NOT_SAVED | {type(e).__name__}: {e}")

    async def decide_request(
        self,
        target: str,
        choice: str,
        decided_by: str = "developer_gui",
    ) -> ApprovalRecord | None:
        """Apply a user authorization choice ('1'=Allow once, '2'=Allow always, '3'=Deny) to an approval ID or tool name."""
        record = await self.approval_repo.get(target)
        qualified_ref = record.qualified_ref if record else ToolRef.parse(target).qualified

        normalized = choice.strip().lower()
        if normalized in ("1", "once", "allow once", "allow_once", "allow-once"):
            status = "APPROVED"
            learned_grant = None
        elif normalized in ("2", "always", "allow always", "allow_always", "allow-always"):
            status = "APPROVED_AND_SAVED"
            learned_grant = qualified_ref
        else:
            status = "DENIED"
            learned_grant = None

        if record:
            recorded = await self.approval_repo.decide(
                record.approval_id,
                status=status,
                decided_by=decided_by,
                learned_grant=learned_grant,
            )
            # Only a decision that was actually recorded (still pending, not expired) may save a permanent grant
            if recorded and learned_grant:
                await self.save_grant(learned_grant)
            return await self.approval_repo.get(record.approval_id)

        if learned_grant:
            await self.save_grant(learned_grant)

        return ApprovalRecord(
            approval_id=target,
            session_id="gui_session",
            qualified_ref=qualified_ref,
            summary_json="{}",
            reason="GUI_APPROVAL",
            status=status,
            requested_at=datetime.now(UTC).isoformat(),
            decided_at=datetime.now(UTC).isoformat(),
            decided_by=decided_by,
            learned_grant=learned_grant,
        )

    async def _handle_gui_prompt(
        self,
        approval_id: str,
        ref: ToolRef,
        args: dict[str, Any],
        reason: str,
        cancel: threading.Event | None = None,
    ) -> None:
        """Run cross-platform GUI popup in background thread and persist decision to repository."""
        try:
            choice = await asyncio.to_thread(
                _ask_gui_or_terminal_choice,
                ref,
                args,
                reason,
                self.timeout_seconds,
                cancel,
            )
            if choice is None:
                return

            existing = await self.approval_repo.get(approval_id)
            if not existing or existing.status != "PENDING":
                return

            await self.decide_request(approval_id, choice, decided_by="developer_gui_modal")
        except Exception as e:
            logger.exception(f"Error handling GUI approval prompt for {approval_id}: {e}")

    async def request_approval(
        self,
        ref: ToolRef,
        args: dict[str, Any],
        session: SessionContext,
        reason: str,
    ) -> ApprovalDecision:
        """Create approval request bound to canonical args_hash and await reviewer decision via GUI modal or the desktop companion."""
        args_hash = compute_args_hash(args)
        approval_id = f"appr_{generate_crockford_token_id()}"
        own_summary_json = json.dumps({
            "tool": ref.qualified,
            "args_hash": args_hash,
            "args": dict(args),
            "expires_at": (datetime.now(UTC) + timedelta(seconds=self.timeout_seconds)).isoformat(),
            "args_sample": {k: str(v)[:60] for k, v in args.items()},
        })
        await self.approval_repo.create_request(
            approval_id=approval_id,
            session_id=session.session_id,
            qualified_ref=ref.qualified,
            summary_json=own_summary_json,
            reason=reason,
        )

        logger.info(
            f"APPROVAL_REQUIRED | id={approval_id} tool={ref.qualified} reason={reason} "
            f"args_hash={args_hash[:12]} -> launching native approval modal (timeout={self.timeout_seconds}s)"
        )

        close_popup = threading.Event()  # set when this request ends for any reason: the popup must not outlive it (T14)
        prompt_task = asyncio.create_task(
            self._handle_gui_prompt(approval_id, ref, args, reason, close_popup)
        )

        start = asyncio.get_event_loop().time()
        poll_interval = 0.05 if self.timeout_seconds <= 2 else 0.15

        try:
            while (asyncio.get_event_loop().time() - start) < self.timeout_seconds:
                record = await self.approval_repo.get(approval_id)
                if record and record.status != "PENDING":
                    if record.status in ("APPROVED", "APPROVED_AND_SAVED"):
                        rejection = self.decision_rejection(record, own_summary_json)
                        if rejection:
                            logger.warning(f"DECISION_REJECTED | Approval {approval_id} for {ref.qualified}: {rejection} -> DENIED")
                            rejected_by = f"decision_rejected:{rejection}"
                            await self.approval_repo.decide(approval_id, status="DENIED", decided_by=rejected_by, override=True)
                            return ApprovalDecision(approval_id=approval_id, status="DENIED", decided_by=rejected_by)
                        # TOCTOU verification (Attack A9 defense): verify args were not mutated after approval request
                        if not self.verify_args_hash(record, args):
                            logger.warning(
                                f"TOCTOU_DETECTED | Approval {approval_id} args_hash mismatch for {ref.qualified} -> DENIED"
                            )
                            await self.approval_repo.decide(
                                approval_id, status="DENIED", decided_by="toctou_args_hash_mismatch", override=True
                            )
                            return ApprovalDecision(
                                approval_id=approval_id,
                                status="DENIED",
                                decided_by="toctou_args_hash_mismatch",
                            )

                    # Persist learned grant if "APPROVED_AND_SAVED" was chosen by another reviewer (the companion)
                    if record.status == "APPROVED_AND_SAVED" and record.decided_by != "developer_gui_modal":
                        await self.save_grant(record.learned_grant or ref.qualified)
                    elif record.status == "APPROVED_AND_SAVED":
                        close_popup.set()
                        await prompt_task  # it is still saving the grant, and is cancelled below

                    return ApprovalDecision(
                        approval_id=approval_id,
                        status=record.status,
                        decided_by=record.decided_by or "unknown",
                        learned_grant=record.learned_grant,
                    )

                await asyncio.sleep(poll_interval)

            # Mark expired on timeout
            await self.approval_repo.decide(approval_id, status="EXPIRED", decided_by="gateway_timeout")
            return ApprovalDecision(
                approval_id=approval_id,
                status="EXPIRED",
                decided_by="gateway_timeout",
            )
        finally:
            close_popup.set()
            if not prompt_task.done():
                prompt_task.cancel()
