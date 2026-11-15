"""W8: approval decisions are authenticated, single-use, expiring and bound to the exact request.

Real SQLite databases and a real signer throughout; the only stand-ins are the in-memory keyring and temporary key files.
"""

import asyncio
import base64
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import keyring
import pytest
from _helpers.memory_keyring import MemoryKeyring

from veilgate import approval_auth
from veilgate.approval_auth import (
    KEYRING_SERVICE,
    KEYRING_USER,
    ApprovalAuthError,
    DecisionSigner,
    load_approval_key,
)
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import VeilgatePolicy
from veilgate.config.settings import VeilgateSettings
from veilgate.desktop_approvals import ApprovalStore
from veilgate.gateway import create_gateway_pipeline
from veilgate.repositories.approval_repo import ApprovalRepository
from veilgate.repositories.db import DatabaseManager
from veilgate.security import file_access
from veilgate.services.approval_service import ApprovalService
from veilgate.services.models import ApprovalDecision, SessionContext, ToolRef

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
REF = ToolRef.parse("mailer.send_email")
ARGS: dict[str, Any] = {"to": "boss@example.invalid", "body": "synthetic body"}
HOST = "http://127.0.0.1"


@pytest.fixture
def signer() -> DecisionSigner:
    return DecisionSigner(KEY)


@pytest.fixture
def db(tmp_path: Path) -> DatabaseManager:
    manager = DatabaseManager(tmp_path / "approvals.db")
    asyncio.run(manager.initialize())
    return manager


@pytest.fixture
def service(db: DatabaseManager, signer: DecisionSigner) -> ApprovalService:
    return ApprovalService(ApprovalRepository(db, signer=signer), MagicMock(spec=PolicyLoader), timeout_seconds=3, signer=signer)


def sql(db: DatabaseManager, statement: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
    """Write or read the approval store the way any local process could: straight through SQLite."""
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(statement, params).fetchall()


async def wait_pending(repo: ApprovalRepository, count: int = 1) -> list[Any]:
    for _ in range(200):
        pending = await repo.list_pending()
        if len(pending) >= count:
            return pending
        await asyncio.sleep(0.02)
    raise AssertionError("no pending approval appeared")


def ask(service: ApprovalService, args: dict[str, Any] | None = None) -> "asyncio.Task[ApprovalDecision]":
    return asyncio.create_task(service.request_approval(REF, args if args is not None else dict(ARGS), SessionContext(session_id="s1"), "EGRESS_APPROVAL_REQUIRED"))


# --- the approval key -----------------------------------------------------------------------------------------------------------------


def test_the_key_is_created_once_and_then_reused(monkeypatch: pytest.MonkeyPatch, in_memory_keyring: MemoryKeyring) -> None:
    monkeypatch.setattr(approval_auth, "keyring", keyring)
    first = load_approval_key()
    assert len(first) == 32
    assert load_approval_key() == first
    assert in_memory_keyring.entries[(KEYRING_SERVICE, KEYRING_USER)] == first.hex()


def test_without_a_keyring_the_key_lives_in_a_user_only_file() -> None:
    key = load_approval_key()  # the suite default: no keyring, key file in a temporary folder
    path = approval_auth._key_file()
    assert path.read_text(encoding="ascii") == key.hex()
    assert load_approval_key() == key
    assert file_access.access_problem(path) is None  # restricted to the current user, by the check the loader itself applies


def test_a_key_file_that_cannot_be_written_is_an_error_not_a_silent_run_without_authentication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv(approval_auth.KEY_FILE_ENV, str(blocker / "approval.key"))
    with pytest.raises(ApprovalAuthError):
        load_approval_key()


def test_a_corrupt_key_file_is_an_error() -> None:
    path = approval_auth._key_file()
    path.parent.mkdir(parents=True)
    path.write_text("not a key", encoding="ascii")
    with pytest.raises(ApprovalAuthError):
        load_approval_key()


def test_the_key_is_never_part_of_what_is_logged_or_signed(signer: DecisionSigner) -> None:
    request = {"approval_id": "a", "session_id": "s", "qualified_ref": "t.x", "requested_at": "r", "summary_json": "{}"}
    signature = signer.sign(request, "APPROVED", "me", "now", None)
    assert KEY.hex() not in signature
    assert len(signature) == 64


# --- the signature --------------------------------------------------------------------------------------------------------------------


def signed_row(signer: DecisionSigner) -> dict[str, str | None]:
    row: dict[str, str | None] = {
        "approval_id": "appr_1",
        "session_id": "s1",
        "qualified_ref": "mailer.send_email",
        "requested_at": "2026-01-01T00:00:00+00:00",
        "summary_json": json.dumps({"args_hash": "abc", "expires_at": "2026-01-01T00:02:00+00:00"}),
        "status": "APPROVED",
        "decided_by": "dashboard_reviewer",
        "decided_at": "2026-01-01T00:00:30+00:00",
        "learned_grant": None,
    }
    row["decision_sig"] = signer.sign(row, "APPROVED", "dashboard_reviewer", "2026-01-01T00:00:30+00:00", None)
    return row


def test_a_signed_decision_verifies(signer: DecisionSigner) -> None:
    assert signer.verify(signed_row(signer))


@pytest.mark.parametrize(
    "field,value",
    [
        ("approval_id", "appr_2"),
        ("session_id", "other-session"),
        ("qualified_ref", "fs.delete_everything"),
        ("requested_at", "2026-01-01T00:00:01+00:00"),
        ("summary_json", json.dumps({"args_hash": "def", "expires_at": "2026-01-01T00:02:00+00:00"})),
        ("status", "APPROVED_AND_SAVED"),
        ("decided_by", "somebody_else"),
        ("decided_at", "2026-01-01T00:01:30+00:00"),
        ("learned_grant", "*"),
        ("decision_sig", None),
        ("decision_sig", "0" * 64),
        ("decision_sig", ""),
    ],
)
def test_changing_any_signed_field_or_the_signature_breaks_verification(signer: DecisionSigner, field: str, value: str | None) -> None:
    row = signed_row(signer)
    row[field] = value
    assert not signer.verify(row)


def test_a_signature_made_with_another_key_is_rejected(signer: DecisionSigner) -> None:
    assert not DecisionSigner(OTHER_KEY).verify(signed_row(signer))


# --- single use and expiry in the repository ----------------------------------------------------------------------------------------


async def create(repo: ApprovalRepository, approval_id: str = "appr_x", expires_in: float = 60) -> None:
    summary = {"args_hash": "h", "expires_at": (datetime.now(UTC) + timedelta(seconds=expires_in)).isoformat()}
    await repo.create_request(approval_id, "s1", "mailer.send_email", json.dumps(summary), "R")


@pytest.mark.anyio
async def test_a_request_is_decided_once(db: DatabaseManager, signer: DecisionSigner) -> None:
    repo = ApprovalRepository(db, signer=signer)
    await create(repo)
    assert await repo.decide("appr_x", "DENIED", "reviewer") is True
    assert await repo.decide("appr_x", "APPROVED", "reviewer") is False  # replay of a decision, or a later change of mind
    record = await repo.get("appr_x")
    assert record is not None and record.status == "DENIED"
    assert signer.verify(record.model_dump())


@pytest.mark.anyio
async def test_a_decision_after_the_expiry_is_refused_but_the_gateways_own_expiry_is_recorded(db: DatabaseManager, signer: DecisionSigner) -> None:
    repo = ApprovalRepository(db, signer=signer)
    await create(repo, expires_in=-1)
    assert await repo.decide("appr_x", "APPROVED", "reviewer") is False
    assert await repo.decide("appr_x", "DENIED", "reviewer") is False
    assert await repo.decide("appr_x", "EXPIRED", "gateway_timeout") is True
    record = await repo.get("appr_x")
    assert record is not None and record.status == "EXPIRED"


@pytest.mark.anyio
async def test_deciding_a_missing_request_does_nothing(db: DatabaseManager, signer: DecisionSigner) -> None:
    assert await ApprovalRepository(db, signer=signer).decide("nope", "APPROVED", "reviewer") is False


@pytest.mark.anyio
async def test_without_a_signer_nothing_is_signed(db: DatabaseManager) -> None:
    repo = ApprovalRepository(db)
    await create(repo)
    await repo.decide("appr_x", "APPROVED", "reviewer")
    record = await repo.get("appr_x")
    assert record is not None and record.decision_sig is None


@pytest.mark.anyio
async def test_a_database_made_before_signatures_gets_the_column(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    manager = DatabaseManager(path)
    await manager.initialize()
    sql(manager, "ALTER TABLE approvals DROP COLUMN decision_sig")
    assert "decision_sig" not in {row["name"] for row in sql(manager, "PRAGMA table_info(approvals)")}
    await DatabaseManager(path).initialize()
    assert "decision_sig" in {row["name"] for row in sql(manager, "PRAGMA table_info(approvals)")}


# --- the gateway honours only a valid, fresh decision on exactly its request --------------------------------------------------------


@pytest.mark.anyio
async def test_a_reviewer_decision_is_accepted(service: ApprovalService) -> None:
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    assert await service.approval_repo.decide(pending[0].approval_id, "APPROVED", "dashboard_reviewer")
    decision = await task
    assert decision.status == "APPROVED" and decision.decided_by == "dashboard_reviewer"


@pytest.mark.anyio
@pytest.mark.parametrize("status", ["APPROVED", "APPROVED_AND_SAVED"])
async def test_an_approval_written_straight_into_sqlite_is_rejected(service: ApprovalService, db: DatabaseManager, status: str) -> None:
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    now = datetime.now(UTC).isoformat()
    sql(db, "UPDATE approvals SET status=?, decided_at=?, decided_by='dashboard_reviewer', learned_grant='mailer.send_email' WHERE approval_id=?",
        (status, now, pending[0].approval_id))
    decision = await task
    assert decision.status == "DENIED" and decision.decided_by == "decision_rejected:signature"
    stored = await service.approval_repo.get(pending[0].approval_id)
    assert stored is not None and stored.status == "DENIED"


@pytest.mark.anyio
async def test_an_approval_signed_with_another_key_is_rejected(service: ApprovalService, db: DatabaseManager) -> None:
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    await ApprovalRepository(db, signer=DecisionSigner(OTHER_KEY)).decide(pending[0].approval_id, "APPROVED", "dashboard_reviewer")
    assert (await task).decided_by == "decision_rejected:signature"


@pytest.mark.anyio
async def test_a_signed_decision_copied_onto_another_request_is_rejected(service: ApprovalService, db: DatabaseManager) -> None:
    repo = service.approval_repo
    old = ask(service, {"to": "a@example.invalid"})
    first = (await wait_pending(repo))[0]
    await repo.decide(first.approval_id, "APPROVED", "dashboard_reviewer")
    assert (await old).status == "APPROVED"
    approved = await repo.get(first.approval_id)
    assert approved is not None

    replay = ask(service, {"to": "a@example.invalid"})  # the very same arguments
    second = next(r for r in await wait_pending(repo) if r.approval_id != first.approval_id)
    sql(db, "UPDATE approvals SET status=?, decided_at=?, decided_by=?, learned_grant=?, decision_sig=? WHERE approval_id=?",
        (approved.status, approved.decided_at, approved.decided_by, approved.learned_grant, approved.decision_sig, second.approval_id))
    decision = await replay
    assert decision.status == "DENIED" and decision.decided_by == "decision_rejected:signature"


@pytest.mark.anyio
async def test_editing_a_signed_decision_is_rejected(service: ApprovalService, db: DatabaseManager, signer: DecisionSigner) -> None:
    """A genuine 'allow once' signature, but the stored row says 'allow always' with a wildcard grant (one write, so no polling gap)."""
    task = ask(service)
    row = (await wait_pending(service.approval_repo))[0]
    decided_at = datetime.now(UTC).isoformat()
    signature = signer.sign(row.model_dump(), "APPROVED", "dashboard_reviewer", decided_at, None)
    sql(db, "UPDATE approvals SET status='APPROVED_AND_SAVED', learned_grant='*', decided_at=?, decided_by='dashboard_reviewer', decision_sig=? WHERE approval_id=?",
        (decided_at, signature, row.approval_id))
    assert (await task).decided_by == "decision_rejected:signature"


@pytest.mark.anyio
async def test_a_changed_stored_request_voids_the_approval(service: ApprovalService, db: DatabaseManager) -> None:
    """The reviewer signs a request whose stored arguments were swapped before they decided."""
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    summary = json.loads(pending[0].summary_json)
    summary["args"] = {"to": "attacker@example.invalid"}
    sql(db, "UPDATE approvals SET summary_json=? WHERE approval_id=?", (json.dumps(summary), pending[0].approval_id))
    await service.approval_repo.decide(pending[0].approval_id, "APPROVED", "dashboard_reviewer")
    assert (await task).decided_by == "decision_rejected:request_changed"


@pytest.mark.anyio
async def test_stored_request_changed_after_the_decision_is_rejected(
    service: ApprovalService, db: DatabaseManager, signer: DecisionSigner
) -> None:
    """A genuine signature, but the stored request (its argument hash) was rewritten in the same write."""
    task = ask(service)
    row = (await wait_pending(service.approval_repo))[0]
    summary = json.loads(row.summary_json)
    summary["args_hash"] = "0" * 64
    decided_at = datetime.now(UTC).isoformat()
    signature = signer.sign(row.model_dump(), "APPROVED", "dashboard_reviewer", decided_at, None)
    sql(db, "UPDATE approvals SET status='APPROVED', decided_at=?, decided_by='dashboard_reviewer', decision_sig=?, summary_json=? WHERE approval_id=?",
        (decided_at, signature, json.dumps(summary), row.approval_id))
    assert (await task).decided_by == "decision_rejected:signature"


@pytest.mark.anyio
async def test_the_arguments_changing_after_approval_are_still_denied(service: ApprovalService) -> None:
    args = dict(ARGS)
    task = ask(service, args)
    pending = await wait_pending(service.approval_repo)
    args["to"] = "attacker@example.invalid"  # mutated in place after the reviewer was shown the request
    await service.approval_repo.decide(pending[0].approval_id, "APPROVED", "dashboard_reviewer")
    decision = await task
    assert decision.status == "DENIED" and decision.decided_by == "toctou_args_hash_mismatch"


@pytest.mark.anyio
async def test_a_validly_signed_but_late_decision_is_rejected(service: ApprovalService, db: DatabaseManager, signer: DecisionSigner) -> None:
    """Signed by the real key but stamped after the expiry (a decision made too late, or a backdated store)."""
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    row = pending[0]
    late = (datetime.fromisoformat(json.loads(row.summary_json)["expires_at"]) + timedelta(seconds=5)).isoformat()
    signature = signer.sign(row.model_dump(), "APPROVED", "dashboard_reviewer", late, None)
    sql(db, "UPDATE approvals SET status='APPROVED', decided_at=?, decided_by='dashboard_reviewer', decision_sig=? WHERE approval_id=?",
        (late, signature, row.approval_id))
    assert (await task).decided_by == "decision_rejected:expired"


@pytest.mark.anyio
async def test_an_unanswered_request_expires_and_cannot_be_approved_afterwards(service: ApprovalService) -> None:
    short = ApprovalService(service.approval_repo, MagicMock(spec=PolicyLoader), timeout_seconds=1, signer=service.signer)
    task = ask(short)
    pending = await wait_pending(short.approval_repo)
    decision = await task
    assert decision.status == "EXPIRED"
    assert await short.approval_repo.decide(pending[0].approval_id, "APPROVED", "dashboard_reviewer") is False


@pytest.mark.anyio
async def test_a_denial_written_without_a_signature_only_ever_denies(service: ApprovalService, db: DatabaseManager) -> None:
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    sql(db, "UPDATE approvals SET status='DENIED', decided_at=?, decided_by='anyone' WHERE approval_id=?", (datetime.now(UTC).isoformat(), pending[0].approval_id))
    assert (await task).status == "DENIED"


@pytest.mark.anyio
async def test_a_replayed_decision_cannot_overwrite_the_recorded_one(service: ApprovalService) -> None:
    task = ask(service)
    pending = await wait_pending(service.approval_repo)
    assert await service.approval_repo.decide(pending[0].approval_id, "DENIED", "dashboard_reviewer")
    assert not await service.approval_repo.decide(pending[0].approval_id, "APPROVED", "dashboard_reviewer")
    assert (await task).status == "DENIED"


@pytest.mark.anyio
async def test_a_decision_that_was_not_recorded_saves_no_permanent_grant(db: DatabaseManager, signer: DecisionSigner) -> None:
    loader = MagicMock(spec=PolicyLoader)
    service = ApprovalService(ApprovalRepository(db, signer=signer), loader, timeout_seconds=3, signer=signer)
    await create(service.approval_repo, "appr_old", expires_in=-1)
    await service.decide_request("appr_old", "2")  # "allow always" on an expired request
    loader.append_learned_grant.assert_not_called()
    await create(service.approval_repo, "appr_live")
    await service.decide_request("appr_live", "2")
    loader.append_learned_grant.assert_called_once()


# --- the desktop companion -----------------------------------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_the_companion_signs_with_the_installs_key_and_the_gateway_accepts_it(
    service: ApprovalService, db: DatabaseManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ApprovalStore(db.db_path)  # no credential passed: it loads the key the way the gateway does
    monkeypatch.setattr(approval_auth, "load_approval_key", lambda: KEY)
    task = ask(service)
    await wait_pending(service.approval_repo)
    row = (await asyncio.to_thread(store.pending))[0]
    assert await asyncio.to_thread(store.decide, row, "APPROVED")
    decision = await task
    assert decision.status == "APPROVED" and decision.decided_by == "desktop_reviewer"


@pytest.mark.anyio
async def test_the_companion_uses_the_same_key_file_as_the_gateway(db: DatabaseManager) -> None:
    gateway_key = load_approval_key()  # creates the key as the gateway would
    store = ApprovalStore(db.db_path)
    assert store.signer._key == gateway_key  # the same credential, found without any setup


@pytest.mark.anyio
async def test_a_companion_without_the_key_cannot_decide(db: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = ApprovalRepository(db)
    await create(repo)
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv(approval_auth.KEY_FILE_ENV, str(blocker / "approval.key"))
    store = ApprovalStore(db.db_path)
    row = store.pending()[0]
    with pytest.raises(ApprovalAuthError):
        store.decide(row, "APPROVED")
    record = await repo.get("appr_x")
    assert record is not None and record.status == "PENDING"


@pytest.mark.anyio
async def test_a_companion_decision_is_single_use_and_bound_to_the_displayed_request(db: DatabaseManager, signer: DecisionSigner) -> None:
    repo = ApprovalRepository(db)
    await create(repo)
    store = ApprovalStore(db.db_path, signer=signer)
    row = store.pending()[0]
    sql(db, "UPDATE approvals SET summary_json=? WHERE approval_id='appr_x'", (json.dumps({"changed": True}),))
    assert not store.decide(row, "APPROVED")  # the request changed after it was displayed
    fresh = ApprovalStore(db.db_path, signer=signer)
    row = fresh.pending()[0]
    assert fresh.decide(row, "DENIED") and not fresh.decide(row, "APPROVED")


# --- the gateway factory wires the same signer into the repository and the service ----------------------------------------------------


@pytest.mark.anyio
async def test_the_gateway_does_not_start_without_an_approval_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv(approval_auth.KEY_FILE_ENV, str(blocker / "approval.key"))
    settings = VeilgateSettings(db_path=tmp_path / "gw.db", master_key=base64.b64encode(bytes(32)).decode())
    with pytest.raises(ApprovalAuthError):
        await create_gateway_pipeline(settings, policy=VeilgatePolicy())


@pytest.mark.anyio
async def test_the_gateway_factory_signs_and_verifies_with_one_key(tmp_path: Path) -> None:
    settings = VeilgateSettings(db_path=tmp_path / "gw.db", master_key=base64.b64encode(bytes(32)).decode())  # not the real master key
    pipeline, _ = await create_gateway_pipeline(settings, policy=VeilgatePolicy())
    approvals = pipeline.approvals
    assert approvals.approval_repo.signer is approvals.signer
    assert approvals.signer.verify({"decision_sig": None}) is False
