"""Scenarios that need a real model session (they spend tokens), driven by the harness in `tests/model_harness/` (it builds the plugin package and the engine environment from this checkout).

How this file works
- It runs only when VEILGATE_E2E_CLAUDE_PROFILE names an isolated profile folder that `claude auth status` reports as logged in. Windows only: the harness drives
  a ConPTY (pywinpty). It needs `uv` and network access once (the plugin's wheel and the engine environment are built from this checkout). Never point the
  profile at your everyday profile.
- A fixture runs `tests/model_harness/run.ps1` twice (`-Mode sessions`, `-Mode approval`) into a temporary folder and every test below reads the rows the harness wrote
  (`results.jsonl`) and requires specific rows to be PASS. A skip means "not run", never "ok".
- VEILGATE_E2E_W9I_REPLAY=<folder> reads saved harness output (`<folder>/sessions/results.jsonl`, `<folder>/approval/results.jsonl`) instead of running it.
  That checks the mapping only; it is NOT evidence of a new model run.

What each approval test validates (do not read more into it)
- SIGNED-STORE: the held call was decided by the companion code path (`companion_decide.py`) writing a signed decision to the SQLite store, with the
  gateway's approval timeout set to 5 s so that no native window opens. This proves the gateway honours a signed decision inside a real Claude Code session.
- NOT validated here (NOT TESTED in a model session): the gateway's native approval window, the dashboard page, and the Tk companion window being operated
  by a person. Those were operated with real clicks only outside model sessions (W8 smoke test, `w8-approvals/smoke/SMOKE_RESULTS.md`).

One-time login of the isolated profile (a terminal of your own; the credential lands in that folder, which must not be synced):
    set CLAUDE_CONFIG_DIR=<profile folder>   then   claude   then   /login   then   /exit
See tests/model_harness/README.md.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PROFILE = os.environ.get("VEILGATE_E2E_CLAUDE_PROFILE", "")
HARNESS_DIR = Path(__file__).resolve().parents[1] / "model_harness"
REPLAY = os.environ.get("VEILGATE_E2E_W9I_REPLAY", "")
SIGNED_STORE = "SIGNED-STORE validation (companion code path, 5 s gateway timeout); not the native window, dashboard or companion UI"


def blocked_reason() -> str | None:
    if REPLAY:
        saved = (Path(REPLAY) / mode / "results.jsonl" for mode in ("sessions", "approval"))
        return None if all(p.is_file() for p in saved) else f"BLOCKED: VEILGATE_E2E_W9I_REPLAY={REPLAY} has no sessions/ and approval/ results.jsonl"
    if sys.platform != "win32":
        return "BLOCKED: the W9i harness is Windows only (ConPTY, Windows plugin package)"
    claude = shutil.which("claude")
    if not claude:
        return "BLOCKED: the `claude` CLI is not on PATH"
    if not PROFILE:
        return "BLOCKED by login: set VEILGATE_E2E_CLAUDE_PROFILE to an isolated, logged-in Claude Code profile folder"
    done = subprocess.run([claude, "auth", "status"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env={**os.environ, "CLAUDE_CONFIG_DIR": PROFILE})
    try:
        logged_in = bool(json.loads(done.stdout).get("loggedIn"))
    except ValueError:
        logged_in = False
    return None if logged_in else f"BLOCKED by login: the profile {PROFILE} is not logged in"


pytestmark = [pytest.mark.model, pytest.mark.skipif(blocked_reason() is not None, reason=blocked_reason() or "")]

Rows = list[dict[str, object]]


def read_rows(folder: Path) -> Rows:
    path = folder / "results.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture(scope="module")
def harness_rows(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Rows]:
    if REPLAY:
        return {mode: read_rows(Path(REPLAY) / mode) for mode in ("sessions", "approval")}
    rows: dict[str, Rows] = {}
    for mode in ("sessions", "approval"):
        out = tmp_path_factory.mktemp(f"w9i_{mode}")
        done = subprocess.run(
            ["powershell", "-NoProfile", "-File", str(HARNESS_DIR / "run.ps1"), "-Mode", mode, "-OutDir", str(out), "-Profile", PROFILE],
            capture_output=True, text=True, timeout=3000, stdin=subprocess.DEVNULL,
        )
        assert (out / "results.jsonl").is_file(), f"the harness wrote no results ({mode}): {done.stdout[-400:]} {done.stderr[-400:]}"
        rows[mode] = read_rows(out)
    return rows


def need(rows: Rows, prefix: str, status: str = "PASS") -> dict[str, object]:
    found = [r for r in rows if str(r["check"]).startswith(prefix)]
    assert found, f"the harness has no row starting with {prefix!r}"
    assert all(r["status"] == status for r in found), f"{prefix!r}: {[(r['status'], r['evidence']) for r in found]}"
    return found[0]


def test_the_model_discovers_the_gateway_tools_and_makes_a_protected_call(harness_rows: dict[str, Rows]) -> None:
    rows = harness_rows["sessions"]
    need(rows, "S1 discovery: the real session finds the plugin gateway tools")
    need(rows, "S1 discovery: the original project servers are not in the session")
    need(rows, "S2 protected call")  # tool called, credential tokenized, the raw key never reached the model


def test_approvals_in_a_real_session_are_approved_denied_and_saved__signed_store(harness_rows: dict[str, Rows]) -> None:
    """SIGNED-STORE validation only (see the module docstring). Expiry has no harness row, so it is not claimed."""
    rows = harness_rows["sessions"]
    need(rows, "S3 deny")
    need(rows, "S3 approve:")
    need(rows, "S3 approve-and-save")
    interactive = harness_rows["approval"]
    need(interactive, "interactive: typed prompt -> call held -> deny through the signed store")
    need(interactive, "interactive: approve-and-save")


def test_a_restarted_session_keeps_the_saved_grant_and_the_protection(harness_rows: dict[str, Rows]) -> None:
    need(harness_rows["sessions"], "S4 restart: saved grant applies")
    need(harness_rows["sessions"], "S4 restart: protection still applies")
    need(harness_rows["approval"], "interactive restart (new process)")


def test_a_server_registered_directly_in_another_scope_bypasses_the_gateway(harness_rows: dict[str, Rows]) -> None:
    rows = harness_rows["sessions"]
    need(rows, "S1 discovery: user and local direct servers also appear")
    leak = need(rows, "S5 bypass", status="INFO")
    assert "secret_seen_by_model" in str(leak["evidence"]) and "True" in str(leak["evidence"]), leak["evidence"]


def test_the_sessionstart_notice_is_shown_in_a_real_session(harness_rows: dict[str, Rows]) -> None:
    rows = harness_rows["sessions"]
    need(rows, "S1 startup notice: the SessionStart hook output appears")
    need(rows, "S1b startup notice reaches the model")
    need(rows, "interactive: the startup notice")  # visible on the interactive terminal
