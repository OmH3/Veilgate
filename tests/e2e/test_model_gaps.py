"""Scenarios that NO test covers yet. They are skipped on purpose and always say so, whether or not a Claude Code profile is logged in:
a skip here means "not run / not covered", never "ok". See test_model_sessions.py for what the model sessions do cover."""

import pytest

SIGNED_STORE = "SIGNED-STORE validation (companion code path, 5 s gateway timeout); not the native window, dashboard or companion UI"


@pytest.mark.model
@pytest.mark.skip(reason="NOT COVERED: a server moved into the project's .mcp.json and held by Claude Code's own approval (M6 of w9-claude-code/e2e_w9_model.py was written but never run)")
def test_a_server_moved_into_the_project_file_is_held_back_by_claude_codes_own_approval() -> None:
    raise AssertionError("not ported")


@pytest.mark.model
@pytest.mark.skip(reason=f"NOT TESTED in a model session: the gateway's native approval window, the dashboard and the Tk companion operated by a person. The approval tests are {SIGNED_STORE}")
def test_approval_ui_surfaces_operated_during_a_model_session() -> None:
    raise AssertionError("not tested")
