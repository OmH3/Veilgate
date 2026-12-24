"""Keeps the gateway on the policy a human accepted, whatever happens to policy.yaml.

The agent the gateway protects against can often write files, policy.yaml included. So an edit is a proposal: the gateway goes on enforcing the
accepted policy, asks for approval beside the running calls, and switches only when the change is approved. The first policy seen for a file is
accepted as it is: there is nothing to compare it with.

The accepted text in the database is the only record of what was accepted. An approval and an "Allow always" choice are written there at once, and
every request compares the policy in force with it, so a restart, a second session or a client that leaves early changes nothing.

Not defended: a process running as the same user that can read the vault key or the approval key (see approval_auth.py), or delete the database.
"""

import asyncio
import contextlib
import hashlib
import os
import sqlite3
from collections.abc import Callable
from typing import TypeVar

from pydantic import JsonValue

from veilgate.config.client_entries import SECRET_QUERY_NAME, looks_like_secret
from veilgate.config.constants import POLICY_CHANGE_REF, ReasonCode
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import ToolPolicySpec, UpstreamSpec, VeilgatePolicy
from veilgate.exceptions.types import ConfigError, VaultCryptoError
from veilgate.repositories.accepted_policy_repo import AcceptedPolicyRepository
from veilgate.services.approval_service import ApprovalService
from veilgate.services.audit_service import AuditService
from veilgate.services.models import SessionContext, ToolRef
from veilgate.utils.logging_utils import setup_logger
from veilgate.utils.redact import MASK, sanitize_error_text

logger = setup_logger("veilgate.services.policy_guard_service")

REVIEW_NOTE = (
    "policy.yaml was edited. Allow this only if you made the change yourself: it decides what Veilgate protects. "
    "Hidden values are shown as ***; two different ids mean two different values."
)
NO_EFFECT = "no setting changes: only comments, layout or names this version does not know"
APPROVED_STATUSES = ("APPROVED", "APPROVED_AND_SAVED")
GATEWAY_SESSION = SessionContext(session_id="gateway")  # for what the gateway does on its own, outside a client's session

VISIBLE_SECRET_CHARS = 6  # enough to recognise a package or file name that only looks like a credential
MAX_SHOWN_CHARS = 10_000

Hide = Callable[[str, str], str]
Item = TypeVar("Item")


def _value_hider() -> Hide:
    """Return hide(value, shown): `shown` plus an id that differs when the value differs. The ids are salted, so they reveal nothing else."""
    salt = os.urandom(16)
    return lambda value, shown: f"{shown} (id {hashlib.blake2b(value.encode(), key=salt, digest_size=3).hexdigest()})"


def _show_text(value: str, hide: Hide) -> str:
    if looks_like_secret(value):
        return hide(value, value[:VISIBLE_SECRET_CHARS] + MASK)
    shown = sanitize_error_text(value, limit=MAX_SHOWN_CHARS)
    return value if shown == value else hide(value, shown)


def _show_named(name: str, value: str, hide: Hide) -> str:
    """A value under a name: hidden when the name is a credential's. Others are shown, because some decide what code runs (NODE_OPTIONS)."""
    return hide(value, MASK) if SECRET_QUERY_NAME.search(name) else _show_text(value, hide)


def _show_upstream(upstream: UpstreamSpec, hide: Hide) -> dict[str, JsonValue]:
    shown: dict[str, JsonValue] = upstream.model_dump(mode="json", exclude_defaults=True, exclude={"args", "env", "headers"})
    for field in ("command", "url"):
        if isinstance(text := shown.get(field), str):
            shown[field] = _show_text(text, hide)
    flags = ["", *upstream.args]  # the argument before each one: `--token` names the value that follows it
    shown["args"] = [_show_named(flag if flag.startswith("-") else "", arg, hide) for flag, arg in zip(flags, upstream.args, strict=False)]
    shown["env"] = {name: _show_named(name, value, hide) for name, value in upstream.env.items()}
    shown["headers"] = {name: hide(value, MASK) for name, value in upstream.headers.items()}
    return {name: value for name, value in shown.items() if value not in ([], {})}


def _show_tool_rule(rule: ToolPolicySpec) -> dict[str, JsonValue]:
    """A rule without its defaults, but always with `allow`: a bare `match` grants access. Nothing is hidden, rules hold no credentials."""
    return {"match": rule.match, "allow": rule.allow, **rule.model_dump(mode="json", exclude_defaults=True)}


def _list_change(old: list[Item], new: list[Item], show: Callable[[Item], JsonValue], *, order_matters: bool = False) -> dict[str, JsonValue]:
    """How a list changed: entries removed and added, and the whole new order when the entries that stayed were moved."""
    change: dict[str, JsonValue] = {}
    if removed := [show(item) for item in old if item not in new]:
        change["removed"] = removed
    added = [(position, item) for position, item in enumerate(new, start=1) if item not in old]
    if added and order_matters:
        change["added"] = [{"position": f"{position} of {len(new)}", "rule": show(item)} for position, item in added]
    elif added:
        change["added"] = [show(item) for _, item in added]
    if [item for item in old if item in new] != [item for item in new if item in old]:
        change["new_order"] = [show(item) for item in new]
    return change


def describe_policy_change(accepted: VeilgatePolicy, proposed: VeilgatePolicy) -> dict[str, JsonValue]:
    """What a reviewer must see: every setting whose effective value differs, defaults included, with credentials hidden."""
    not_compared = {name for name in VeilgatePolicy.model_fields if name.startswith("loaded_")} | {"tools", "upstreams"}
    before = accepted.model_dump(mode="json", exclude=not_compared)
    after = proposed.model_dump(mode="json", exclude=not_compared)
    changes: dict[str, JsonValue] = {}
    for name, new in after.items():
        old = before[name]
        if old != new:
            is_list = isinstance(old, list) and isinstance(new, list)
            changes[name] = _list_change(old, new, lambda item: item) if is_list else {"from": old, "to": new}

    hide = _value_hider()
    if accepted.upstreams != proposed.upstreams:
        changes["upstreams"] = _list_change(accepted.upstreams, proposed.upstreams, lambda upstream: _show_upstream(upstream, hide))
    old_rules, new_rules = ([t for t in policy.tools if not t.shapes_results_only] for policy in (accepted, proposed))
    if old_rules != new_rules:
        changes["tools"] = _list_change(old_rules, new_rules, _show_tool_rule, order_matters=True)
    return changes


class PolicyGuardService:
    """Decides which policy text is in force and has changes to it reviewed."""

    def __init__(self, loader: PolicyLoader, repo: AcceptedPolicyRepository, approvals: ApprovalService, audit: AuditService) -> None:
        self._loader: PolicyLoader = loader
        self._repo: AcceptedPolicyRepository = repo
        self._approvals: ApprovalService = approvals
        self._audit: AuditService = audit
        # Fixed once, and links are not followed: swapping the file for a link must not make it look like another, never accepted, file
        self._path: str = os.path.normcase(os.path.abspath(loader.policy_path)) if loader.policy_path else ""
        self._is_active: bool = False
        self._text_in_force: str | None = None
        self._asked_about: set[str] = set()  # edits already reviewed or refused since the last accepted change: not asked about twice
        self._review: asyncio.Task[None] | None = None

    async def start(self) -> VeilgatePolicy:
        """Return the policy to start with. Until this is called the guard does nothing: a policy built in code has no file to guard.

        Raises:
            ConfigError: if the accepted policy exists but cannot be read back (starting on the file instead would accept any edit), or if
                none was accepted yet and the file is not a valid policy.
        """
        self._is_active = True
        self._approvals.on_grant_saved = self._record_grant
        try:
            accepted = await self._repo.get(self._path)
        except VaultCryptoError as e:
            raise ConfigError(
                safe_message="The accepted policy in veilgate.db cannot be decrypted: the master key changed or is damaged. Restore the key, "
                "or check policy.yaml yourself and move veilgate.db away to start fresh.",
                details={"policy_path": self._path},
            ) from e
        if accepted is not None:
            return self._put_in_force(accepted)
        policy = self._loader.load()
        if self._loader.loaded_text is not None:
            await self._record(self._loader.loaded_text, GATEWAY_SESSION, ReasonCode.POLICY_FIRST_USE)
            self._text_in_force = self._loader.loaded_text
        return policy

    async def sync(self, session: SessionContext) -> VeilgatePolicy | None:
        """Return a newly accepted policy to switch to, or None to stay on the current one. Never waits for a reviewer."""
        if not self._is_active:
            return None
        try:
            accepted = await self._repo.get(self._path)
            if accepted is not None and accepted != self._text_in_force:
                return self._put_in_force(accepted)
            return await self._check_file(session)
        except (ConfigError, VaultCryptoError) as e:
            logger.warning(f"POLICY_CHANGE_IGNORED | {e.safe_message}")
        return None

    async def aclose(self) -> None:
        """Stop a review that is still open."""
        if self._review is not None:
            self._review.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._review

    async def _check_file(self, session: SessionContext) -> VeilgatePolicy | None:
        """Accept the first policy.yaml there is; have any edit of an accepted one reviewed."""
        text = self._loader.read_text()
        if text is None or text == self._text_in_force or text in self._asked_about or self._review is not None:
            return None
        if self._text_in_force is None:
            self._loader.compile(text)  # raises when invalid: only a policy that works is accepted
            await self._record(text, session, ReasonCode.POLICY_FIRST_USE)
            return self._put_in_force(text)
        logger.warning("POLICY_CHANGED | policy.yaml differs from the accepted policy, which stays in force until the change is approved")
        self._asked_about.add(text)
        self._review = asyncio.create_task(self._ask(text, self._loader.compile(text), session.model_copy()))
        return None

    async def _ask(self, text: str, proposed: VeilgatePolicy, session: SessionContext) -> None:
        """Have one change reviewed; an approval is recorded at once and put in force by the next `sync`."""
        try:
            changes = describe_policy_change(self._loader.load(), proposed)
            decision = await self._approvals.request_approval(
                ref=ToolRef.parse(POLICY_CHANGE_REF), args={"note": REVIEW_NOTE, "changes": changes or NO_EFFECT}, session=session, reason="POLICY_CHANGE_REVIEW"
            )
            if decision.status in APPROVED_STATUSES:
                await self._record(text, session, ReasonCode.POLICY_CHANGE_ACCEPTED)
                self._loader.use(text, proposed)
                return
            details = {"status": decision.status, "decided_by": decision.decided_by, "settings": ", ".join(changes)}
            await self._audit.record(kind="POLICY", session=session, reason=ReasonCode.POLICY_CHANGE_REJECTED, details=details)
            logger.warning("POLICY_CHANGE_REJECTED | the accepted policy stays in force; the edit is still in policy.yaml")
        except Exception as e:  # noqa: BLE001 - background task: nobody awaits it, and an answer that was not recorded does not count
            self._asked_about.discard(text)
            logger.exception(f"ERROR | {type(e).__name__}: {e}")
        finally:
            self._review = None

    async def _record_grant(self, text: str) -> None:
        """Accept the text that an "Allow always" choice wrote. The loader refuses that choice while the file holds an unreviewed edit."""
        try:
            await self._record(text, GATEWAY_SESSION, ReasonCode.POLICY_CHANGE_ACCEPTED)
        except sqlite3.Error:
            if self._text_in_force is not None:  # not accepted after all: the grant in the file is now an edit like any other
                self._loader.use(self._text_in_force, self._loader.compile(self._text_in_force))
            raise

    async def _record(self, text: str, session: SessionContext, reason: ReasonCode) -> None:
        """Store `text` as accepted. The audit event comes first, so that no policy is ever in force without one."""
        await self._audit.record(kind="POLICY", session=session, reason=reason)
        await self._repo.save(self._path, text)

    def _put_in_force(self, accepted: str) -> VeilgatePolicy:
        policy = self._loader.load() if self._loader.loaded_text == accepted else self._loader.compile(accepted)
        self._loader.use(accepted, policy)
        self._text_in_force = accepted
        self._asked_about.clear()
        return policy
