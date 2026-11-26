"""#16: a destructive tool (delete / exec capability) that no rule or grant covers is held for a human approval, even when unlisted tools are allowed.

Found in a live session: `invoicedb_delete_invoice` ran with no approval under the `recommended` policy. `approve_capabilities` (default: delete; exec opt-in) closes that.
"""

import pytest

from veilgate.config.constants import ReasonCode
from veilgate.config.policy_models import Capability, LearnedGrant, ToolPolicySpec, VeilgatePolicy
from veilgate.repositories.models import CatalogEntryRecord
from veilgate.services.acl_service import AclService
from veilgate.services.models import SessionContext, ToolRef


def entry(qualified: str, *caps: Capability) -> CatalogEntryRecord:
    return CatalogEntryRecord(
        qualified_ref=qualified, server_id=qualified.split(".")[0], fingerprint="fp", capabilities=[c.value for c in caps],
        first_seen_at="2026-01-01T00:00:00Z", updated_at="2026-01-01T00:00:00Z",
    )


def decide(policy: VeilgatePolicy, name: str, *caps: Capability) -> tuple[str, str, str]:
    ref = ToolRef.parse(name)
    d = AclService(policy).decide(ref, SessionContext(session_id="s"), entry(ref.qualified, *caps))
    return d.decision, d.reason, d.matched_rule


def test_an_unlisted_delete_tool_needs_approval_by_default() -> None:
    decision, reason, rule = decide(VeilgatePolicy(), "invoicedb_delete_invoice", Capability.DELETE)
    assert decision == "REQUIRE_APPROVAL" and reason == ReasonCode.APPROVAL_REQUIRED and rule == "approve_capabilities:delete"


@pytest.mark.parametrize("cap", [Capability.READ, Capability.WRITE, Capability.EXEC])
def test_reads_writes_and_exec_stay_allowed_by_default(cap: Capability) -> None:
    """exec is opt-in: core-verbs tags SQL tools such as execute_query as exec, and asking for every query would be noise."""
    assert decide(VeilgatePolicy(), "duckdb_execute_query", cap)[0] == "ALLOW"


def test_exec_can_be_held_too() -> None:
    policy = VeilgatePolicy(approve_capabilities=[Capability.DELETE, Capability.EXEC])
    assert decide(policy, "shell_exec_command", Capability.EXEC)[:1] == ("REQUIRE_APPROVAL",)


def test_a_tool_rule_decides_before_the_capability_check() -> None:
    policy = VeilgatePolicy(tools=[ToolPolicySpec(match="invoicedb.delete_*", allow=True)])
    assert decide(policy, "invoicedb_delete_invoice", Capability.DELETE)[0] == "ALLOW"
    denied = VeilgatePolicy(tools=[ToolPolicySpec(match="invoicedb.delete_*", allow=False)])
    assert decide(denied, "invoicedb_delete_invoice", Capability.DELETE)[0] == "DENY"


def test_allow_always_is_remembered() -> None:
    grant = LearnedGrant(grant_id="g1", pattern="invoicedb.delete_invoice", token_type="*", created_at="2026-01-01T00:00:00Z")
    policy = VeilgatePolicy(learned_grants=[grant])
    assert decide(policy, "invoicedb_delete_invoice", Capability.DELETE)[0] == "ALLOW"


def test_an_empty_list_turns_the_check_off() -> None:
    assert decide(VeilgatePolicy(approve_capabilities=[]), "invoicedb_delete_invoice", Capability.DELETE)[0] == "ALLOW"


def test_strict_still_denies_unlisted_tools() -> None:
    assert decide(VeilgatePolicy(default_tool_allow=False), "invoicedb_delete_invoice", Capability.DELETE)[0] == "DENY"


def test_a_tool_with_no_catalog_entry_is_not_guessed_destructive() -> None:
    ref = ToolRef.parse("invoicedb_delete_invoice")
    assert AclService(VeilgatePolicy()).decide(ref, SessionContext(session_id="s"), None).decision == "ALLOW"
