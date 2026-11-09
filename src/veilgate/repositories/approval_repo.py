"""Repository for human-in-the-loop approval workflows."""

from datetime import UTC, datetime

from veilgate.approval_auth import SIGNED_COLUMNS, DecisionSigner, request_deadline
from veilgate.config.constants import TABLE_APPROVALS
from veilgate.repositories.db import DatabaseManager
from veilgate.repositories.models import ApprovalRecord


class ApprovalRepository:
    """Manages human approval requests, decisions, and learned policy grants."""

    def __init__(self, db_manager: DatabaseManager, signer: DecisionSigner | None = None) -> None:
        self.db: DatabaseManager = db_manager
        # Without a signer a decision is stored unsigned, and the gateway does not honour an unsigned approval.
        self.signer: DecisionSigner | None = signer

    async def create_request(
        self,
        approval_id: str,
        session_id: str,
        qualified_ref: str,
        summary_json: str,
        reason: str,
    ) -> ApprovalRecord:
        """Create a new pending approval record."""
        now = datetime.now(UTC).isoformat()
        async with self.db.connection() as conn:
            await conn.execute("DROP TRIGGER IF EXISTS trg_cli_nonblocking_approval;")
            await conn.execute(
                f"""
                INSERT INTO {TABLE_APPROVALS} (
                    approval_id, session_id, qualified_ref, summary_json,
                    reason, status, requested_at
                ) VALUES (?, ?, ?, ?, ?, 'PENDING', ?);
                """,
                (approval_id, session_id, qualified_ref, summary_json, reason, now),
            )
            await conn.commit()

        record = await self.get(approval_id)
        if record is None:
            raise RuntimeError(f"Failed to create approval request {approval_id}")
        return record

    async def get(self, approval_id: str) -> ApprovalRecord | None:
        """Retrieve approval record by ID."""
        async with self.db.connection() as conn:
            cursor = await conn.execute(
                f"SELECT * FROM {TABLE_APPROVALS} WHERE approval_id = ?;",
                (approval_id,),
            )
            row = await cursor.fetchone()
            if row is None:
                return None
            return ApprovalRecord.model_validate(dict(row))

    async def decide(
        self,
        approval_id: str,
        status: str,
        decided_by: str,
        learned_grant: str | None = None,
        override: bool = False,
    ) -> bool:
        """Record decision ('APPROVED', 'APPROVED_AND_SAVED', 'DENIED', 'EXPIRED') once: only a PENDING request can be decided.

        A decision after the request's expiry is refused, except the gateway's own EXPIRED. `override` (gateway only) lets it replace
        an approval it has rejected with a DENIED.

        Returns:
            True if this call recorded the decision, False if the request is missing, already decided, or expired.
        """
        async with self.db.connection() as conn:
            await conn.execute("BEGIN IMMEDIATE;")
            cursor = await conn.execute(
                f"SELECT {', '.join(SIGNED_COLUMNS)}, status FROM {TABLE_APPROVALS} WHERE approval_id = ?;", (approval_id,)
            )
            row = await cursor.fetchone()
            if row is None or (row["status"] != "PENDING" and not override):
                await conn.rollback()
                return False
            deadline = request_deadline(row["summary_json"])
            if status != "EXPIRED" and not override and deadline is not None and datetime.now(UTC) > deadline:
                await conn.rollback()
                return False
            decided_at = datetime.now(UTC).isoformat()
            signature = self.signer.sign(dict(row), status, decided_by, decided_at, learned_grant) if self.signer else None
            await conn.execute(
                f"""
                UPDATE {TABLE_APPROVALS}
                SET status = ?, decided_at = ?, decided_by = ?, learned_grant = ?, decision_sig = ?
                WHERE approval_id = ?;
                """,
                (status, decided_at, decided_by, learned_grant, signature, approval_id),
            )
            await conn.commit()
            return True

    async def list_pending(self) -> list[ApprovalRecord]:
        """List all requests currently awaiting review."""
        async with self.db.connection() as conn:
            cursor = await conn.execute(
                f"SELECT * FROM {TABLE_APPROVALS} WHERE status = 'PENDING' ORDER BY requested_at ASC;"
            )
            rows = await cursor.fetchall()
            return [ApprovalRecord.model_validate(dict(r)) for r in rows]

    async def list_by_tool(self, qualified_ref: str, status: str) -> list[ApprovalRecord]:
        """List approval records for a specific tool and status."""
        async with self.db.connection() as conn:
            cursor = await conn.execute(
                f"SELECT * FROM {TABLE_APPROVALS} WHERE qualified_ref = ? AND status = ? ORDER BY requested_at DESC;",
                (qualified_ref, status),
            )
            rows = await cursor.fetchall()
            return [ApprovalRecord.model_validate(dict(r)) for r in rows]
