"""Keeps the gateway on the policy a human accepted, whatever happens to policy.yaml.

The agent the gateway protects against can often write files, policy.yaml included. So an edit is a proposal: the gateway goes on enforcing the
accepted policy, asks for approval beside the running calls, and switches only when the change is approved. The accepted text is stored, so a
restart does not let an edit in either. The first policy seen for a file is accepted as it is: there is nothing to compare it with.

Not defended: a process running as the same user that can read the vault key or the approval key (see approval_auth.py).
"""

import asyncio
import contextlib
from collections.abc import Mapping

from pydantic import JsonValue

from veilgate.config.client_entries import looks_like_secret
from veilgate.config.constants import POLICY_CHANGE_REF, ReasonCode
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import VeilgatePolicy
from veilgate.exceptions.types import ConfigError, VaultCryptoError
from veilgate.repositories.accepted_policy_repo import AcceptedPolicyRepository
from veilgate.services.approval_service import ApprovalService
from veilgate.services.audit_service import AuditService
from veilgate.services.models import SessionContext, ToolRef
from veilgate.utils.logging_utils import setup_logger
from veilgate.utils.redact import MASK, mask_url

logger = setup_logger("veilgate.services.policy_guard_service")

REVIEW_NOTE = "policy.yaml was edited. Allow this only if you made the change yourself: it decides what Veilgate protects."
APPROVED_STATUSES = ("APPROVED", "APPROVED_AND_SAVED")


def _settings(policy: VeilgatePolicy) -> dict[str, JsonValue]:
    """The settings a user can write, without defaults, compiled rule packs or the rule compiled from protect/drop."""
    packs = {name for name in VeilgatePolicy.model_fields if name.startswith("loaded_")}
    settings: dict[str, JsonValue] = policy.model_dump(mode="json", exclude=packs | {"tools"}, exclude_defaults=True)
    settings["tools"] = [t.model_dump(mode="json", exclude_defaults=True) for t in policy.tools if not t.shapes_results_only]
    return settings


def _hide_secrets(value: JsonValue, name: str = "") -> JsonValue:
    """The same value for display: no `env` or `headers` values, and nothing that looks like a credential."""
    if isinstance(value, dict):
        return {k: MASK if name in ("env", "headers") else _hide_secrets(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_hide_secrets(item, name) for item in value]
    if isinstance(value, str):
        return mask_url(value) if "://" in value else MASK if looks_like_secret(value) else value
    return value


def describe_policy_change(accepted: VeilgatePolicy, proposed: VeilgatePolicy) -> dict[str, JsonValue]:
    """What a reviewer must see: every setting that differs, lists as removed and added entries, secrets hidden."""
    before, after = _settings(accepted), _settings(proposed)
    changes: dict[str, JsonValue] = {}
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        if old == new:
            continue
        if isinstance(old or [], list) and isinstance(new or [], list):
            old_items, new_items = list(old or []), list(new or [])  # type: ignore[arg-type]  # both are lists here
            removed, added = [i for i in old_items if i not in new_items], [i for i in new_items if i not in old_items]
            changes[name] = _hide_secrets({"removed": removed, "added": added} if removed or added else {"new_order": new_items})
        else:
            changes[name] = _hide_secrets({"from": "(default)" if old is None else old, "to": "(default)" if new is None else new})
    return changes


class PolicyGuardService:
    """Decides which policy text is in force and has changes to it reviewed."""

    def __init__(self, loader: PolicyLoader, repo: AcceptedPolicyRepository, approvals: ApprovalService, audit: AuditService) -> None:
        self._loader: PolicyLoader = loader
        self._repo: AcceptedPolicyRepository = repo
        self._approvals: ApprovalService = approvals
        self._audit: AuditService = audit
        self._is_active: bool = False
        self._accepted_text: str | None = None
        self._asked_about: set[str] = set()  # texts already reviewed or refused in this process: never asked about twice
        self._review: asyncio.Task[None] | None = None
        self._approved: tuple[str, VeilgatePolicy] | None = None

    @property
    def _path(self) -> str:
        return str(self._loader.policy_path.resolve()) if self._loader.policy_path else ""

    async def start(self, session: SessionContext) -> VeilgatePolicy:
        """Return the policy to start with. Until this is called the guard does nothing: a policy built in code has no file to guard.

        Raises:
            ConfigError: if the accepted policy exists but cannot be read back. Starting on the file instead would accept any edit.
        """
        policy = self._loader.load()
        text = self._loader.loaded_text
        self._is_active = True
        try:
            stored = await self._repo.get(self._path)
        except VaultCryptoError as e:
            raise ConfigError(
                safe_message="The accepted policy in veilgate.db cannot be decrypted: the master key changed or is damaged. Restore the key, "
                "or check policy.yaml yourself and move veilgate.db away to start fresh.",
                details={"policy_path": self._path},
            ) from e
        if stored is None:
            if text is not None:
                await self._accept(text, session, ReasonCode.POLICY_FIRST_USE)
            return policy
        self._accepted_text = stored
        if stored != text:
            logger.warning("POLICY_CHANGED | policy.yaml differs from the accepted policy; the accepted one stays in force until the change is approved")
            policy = self._loader.compile(stored)
            self._loader.use(stored, policy)
        return policy

    async def sync(self, session: SessionContext) -> VeilgatePolicy | None:
        """Return a newly accepted policy to switch to, or None to stay on the current one. Never waits for a reviewer."""
        if not self._is_active:
            return None
        if self._approved is not None:
            (text, policy), self._approved = self._approved, None
            self._loader.use(text, policy)
            await self._accept(text, session, ReasonCode.POLICY_CHANGE_ACCEPTED)
            return policy
        if self._loader.granted_text is not None:  # an "Allow always" choice, which is never saved over an unreviewed edit
            granted, self._loader.granted_text = self._loader.granted_text, None
            await self._accept(granted, session, ReasonCode.POLICY_CHANGE_ACCEPTED)
            return self._loader.load()
        try:
            return await self._check_file(session)
        except (ConfigError, VaultCryptoError) as e:
            logger.warning(f"POLICY_CHANGE_IGNORED | {e.safe_message}")
        return None

    async def _check_file(self, session: SessionContext) -> VeilgatePolicy | None:
        """Compare policy.yaml with the accepted text: adopt what was accepted elsewhere or is the first policy, and have an edit reviewed."""
        text = self._loader.read_text()
        if text is None or text == self._accepted_text or text in self._asked_about:
            return None
        stored = await self._repo.get(self._path)
        if stored is None or stored == text:  # the first policy for this file, or one accepted in another session
            policy = self._loader.compile(text)
            self._loader.use(text, policy)
            self._accepted_text = text
            if stored is None:
                await self._accept(text, session, ReasonCode.POLICY_FIRST_USE)
            return policy
        if self._review is None:
            self._asked_about.add(text)
            self._review = asyncio.create_task(self._ask(text, self._loader.compile(text), session.model_copy()))
        return None

    async def aclose(self) -> None:
        """Stop a review that is still open."""
        if self._review is not None:
            self._review.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._review

    async def _ask(self, text: str, proposed: VeilgatePolicy, session: SessionContext) -> None:
        """Have one change reviewed; an approval is picked up by the next `sync`."""
        try:
            changes: Mapping[str, JsonValue] = describe_policy_change(self._loader.load(), proposed)
            decision = await self._approvals.request_approval(
                ref=ToolRef.parse(POLICY_CHANGE_REF), args={"note": REVIEW_NOTE, "changes": dict(changes)}, session=session, reason="POLICY_CHANGE_REVIEW"
            )
            if decision.status in APPROVED_STATUSES and self._loader.read_text() == text:
                self._approved = (text, proposed)
                return
            details: dict[str, str] = {"status": decision.status, "decided_by": decision.decided_by, "settings": ", ".join(changes)}
            await self._audit.record(kind="POLICY", session=session, reason=ReasonCode.POLICY_CHANGE_REJECTED, details=details)
            logger.warning("POLICY_CHANGE_REJECTED | the accepted policy stays in force; the edit is still in policy.yaml")
        except Exception as e:  # noqa: BLE001 - background task: nobody awaits it, and no answer means the change is not accepted
            logger.exception(f"ERROR | {type(e).__name__}: {e}")
        finally:
            self._review = None

    async def _accept(self, text: str, session: SessionContext, reason: ReasonCode) -> None:
        await self._repo.save(self._path, text)
        self._accepted_text = text
        await self._audit.record(kind="POLICY", session=session, reason=reason)
