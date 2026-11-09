"""`veilgate adopt`: merge into an existing policy, keep every backup, restore, and never half-write (W1; decisions D1, D2).

Synthetic configs only, in tmp_path; nothing outside it is read or written.
"""

import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import veilgate
from veilgate.adopt import list_backups
from veilgate.cli import app

runner = CliRunner()

NOTES = {"command": "python", "args": ["notes.py"]}
MAIL = {"command": "python", "args": ["mail.py"], "env": {"MAIL_HOST": "synthetic.invalid"}}
GATEWAY = {"command": "uvx", "args": ["veilgate", "run", "--config", "POLICY"]}


class Setup:
    def __init__(self, tmp_path: Path, name: str = "mcp.json") -> None:
        self.client = tmp_path / name
        self.policy = tmp_path / "policy.yaml"

    def write_client(self, servers: dict[str, object], **extra: object) -> None:
        self.client.write_text(json.dumps({"mcpServers": servers, **extra}, indent=2), encoding="utf-8")

    def adopt(self, *extra: str) -> object:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def servers(self) -> dict[str, object]:
        return json.loads(self.client.read_text(encoding="utf-8"))["mcpServers"]

    def upstreams(self) -> list[dict[str, object]]:
        return yaml.safe_load(self.policy.read_text(encoding="utf-8"))["upstreams"]

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.client.parent.iterdir()}


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


def test_tests_run_against_the_working_tree_source() -> None:
    source_tree = Path(__file__).resolve().parents[2] / "src"
    assert Path(veilgate.__file__).resolve().is_relative_to(source_tree), f"imported {veilgate.__file__}, not {source_tree}"


# ── first run ─────────────────────────────────────────────────────────────────
def test_first_run_writes_policy_rewires_the_client_and_backs_up_the_original(setup: Setup) -> None:
    setup.write_client({"notes": NOTES, "mail": MAIL})
    original = setup.client.read_bytes()
    result = setup.adopt()
    assert result.exit_code == 0, result.output
    assert [u["id"] for u in setup.upstreams()] == ["notes", "mail"]
    assert list(setup.servers()) == ["veilgate"]
    backups = list_backups(setup.client)
    assert len(backups) == 1
    assert backups[0].read_bytes() == original, "the backup is the original file, byte for byte"
    assert "added 2" in result.output


def test_adopted_policy_validates(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    assert runner.invoke(app, ["validate", "--config", str(setup.policy)]).exit_code == 0


# ── re-runs ───────────────────────────────────────────────────────────────────
def test_rerun_with_only_veilgate_touches_nothing(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    before = setup.files()
    result = setup.adopt()
    assert result.exit_code == 0
    assert "Nothing to adopt" in result.output
    assert setup.files() == before, "no file changed and no backup was added"


def test_rerun_appends_new_servers_and_keeps_existing_upstreams_and_user_edits(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    edited = yaml.safe_load(setup.policy.read_text(encoding="utf-8"))
    edited["protect"] = ["my_own_keyword"]
    edited["default_tool_allow"] = False
    edited["upstreams"][0]["trust"] = "trusted"
    setup.policy.write_text(yaml.safe_dump(edited, sort_keys=False), encoding="utf-8")

    setup.write_client({"veilgate": setup.servers()["veilgate"], "mail": MAIL})
    result = setup.adopt()
    assert result.exit_code == 0, result.output
    after = yaml.safe_load(setup.policy.read_text(encoding="utf-8"))
    assert after["protect"] == ["my_own_keyword"]
    assert after["default_tool_allow"] is False
    assert [u["id"] for u in after["upstreams"]] == ["notes", "mail"]
    assert after["upstreams"][0]["trust"] == "trusted"
    assert "added 1" in result.output
    assert "kept 1" in result.output
    assert list(setup.servers()) == ["veilgate"]


def test_a_server_already_in_the_policy_with_the_same_definition_is_not_duplicated(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    setup.write_client({"veilgate": setup.servers()["veilgate"], "notes": NOTES})
    assert setup.adopt().exit_code == 0
    assert [u["id"] for u in setup.upstreams()] == ["notes"]
    assert list(setup.servers()) == ["veilgate"], "the client is still rewired"


def test_adopting_into_an_existing_user_policy_keeps_it(setup: Setup) -> None:
    setup.policy.write_text("version: '1'\nextends: strict\nprotect: [mine]\n", encoding="utf-8")
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    policy = yaml.safe_load(setup.policy.read_text(encoding="utf-8"))
    assert policy["extends"] == "strict"
    assert policy["protect"] == ["mine"]
    assert [u["id"] for u in policy["upstreams"]] == ["notes"]
    assert len(list(setup.policy.parent.glob("policy.veilgate.bak.*.yaml"))) == 1, "the policy was backed up before being rewritten"


def test_other_client_settings_and_an_existing_gateway_entry_are_preserved(setup: Setup) -> None:
    gateway = {**GATEWAY, "args": ["veilgate", "run", "--config", str(setup.policy.resolve())], "note": "mine"}
    setup.write_client({"veilgate": gateway, "notes": NOTES}, theme="dark")
    assert setup.adopt().exit_code == 0
    config = json.loads(setup.client.read_text(encoding="utf-8"))
    assert config["theme"] == "dark"
    assert config["mcpServers"] == {"veilgate": gateway}


# ── backups are never overwritten ─────────────────────────────────────────────
def test_every_run_writes_a_new_backup_and_keeps_the_first_one_intact(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    original = setup.client.read_bytes()
    assert setup.adopt().exit_code == 0
    setup.write_client({"veilgate": setup.servers()["veilgate"], "mail": MAIL})
    assert setup.adopt().exit_code == 0
    backups = list_backups(setup.client)
    assert len(backups) == 2
    assert backups[0].read_bytes() == original
    assert "mail" in backups[1].read_text(encoding="utf-8")


def test_a_backup_from_an_older_version_is_never_overwritten(setup: Setup) -> None:
    legacy = setup.client.with_suffix(".veilgate.bak.json")
    legacy.write_text('{"mcpServers": {"precious": {"command": "x"}}}', encoding="utf-8")
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    assert legacy.read_text(encoding="utf-8") == '{"mcpServers": {"precious": {"command": "x"}}}'
    assert list_backups(setup.client)[0] == legacy
    assert len(list_backups(setup.client)) == 2


# ── refusals write nothing ────────────────────────────────────────────────────
def test_collision_with_an_existing_upstream_with_a_different_command_is_refused(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    setup.write_client({"veilgate": setup.servers()["veilgate"], "notes": {"command": "python", "args": ["other.py"]}})
    before = setup.files()
    result = setup.adopt()
    assert result.exit_code == 1
    assert "notes" in result.output
    assert setup.files() == before


def test_two_client_servers_that_become_one_id_are_both_adopted_with_a_suffix(setup: Setup) -> None:
    """W2 replaced the W1 refusal: names that clash only with each other get a numeric suffix."""
    setup.write_client({"my_notes": NOTES, "mynotes": MAIL})
    result = setup.adopt()
    assert result.exit_code == 0, result.output
    assert [(u["id"], u["source_name"]) for u in setup.upstreams()] == [("mynotes", "my_notes"), ("mynotes2", "mynotes")]
    assert "my_notes -> mynotes -> tools exposed as mynotes_<tool>" in result.output
    assert "mynotes -> mynotes2" in result.output


def test_a_gateway_entry_wired_to_another_policy_is_refused(setup: Setup) -> None:
    gateway = {**GATEWAY, "args": ["veilgate", "run", "--config", str(setup.policy.parent / "elsewhere.yaml")]}
    setup.write_client({"veilgate": gateway, "notes": NOTES})
    before = setup.files()
    result = setup.adopt()
    assert result.exit_code == 1
    assert "elsewhere.yaml" in result.output
    assert setup.files() == before


@pytest.mark.parametrize("text", ["upstreams: [unclosed", "- just\n- a list\n", "upstreams: nope\n"])
def test_an_unreadable_existing_policy_is_refused_and_left_alone(setup: Setup, text: str) -> None:
    setup.policy.write_text(text, encoding="utf-8")
    setup.write_client({"notes": NOTES})
    before = setup.files()
    assert setup.adopt().exit_code == 1
    assert setup.files() == before


# ── atomic writes ─────────────────────────────────────────────────────────────
def fail_nth_replace(monkeypatch: pytest.MonkeyPatch, n: int) -> None:
    real: Callable[[str | Path, str | Path], None] = os.replace
    calls = {"count": 0}

    def replace(src: str | Path, dst: str | Path) -> None:
        calls["count"] += 1
        if calls["count"] == n:
            raise OSError("synthetic disk failure")
        real(src, dst)

    monkeypatch.setattr("veilgate.adopt.os.replace", replace)


def test_a_failed_policy_write_leaves_policy_and_client_unchanged(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    setup.write_client({"notes": NOTES})
    fail_nth_replace(monkeypatch, 1)
    before_client = setup.client.read_bytes()
    result = setup.adopt()
    assert result.exit_code == 1
    assert setup.client.read_bytes() == before_client
    assert not setup.policy.exists()
    assert not list(setup.client.parent.glob("*.tmp")), "no temp file is left behind"


def test_a_failed_client_write_keeps_the_client_and_a_rerun_completes(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    setup.write_client({"notes": NOTES})
    before_client = setup.client.read_bytes()
    fail_nth_replace(monkeypatch, 2)
    assert setup.adopt().exit_code == 1
    assert setup.client.read_bytes() == before_client
    assert not list(setup.client.parent.glob("*.tmp"))
    monkeypatch.undo()
    assert setup.adopt().exit_code == 0
    assert [u["id"] for u in setup.upstreams()] == ["notes"], "the interrupted run did not duplicate the upstream"
    assert list(setup.servers()) == ["veilgate"]


# ── dry run ───────────────────────────────────────────────────────────────────
def test_dry_run_prints_the_plan_and_writes_nothing(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    before = setup.files()
    result = setup.adopt("--dry-run")
    assert result.exit_code == 0
    assert "DRY RUN" in result.output
    assert "+  - id: notes" in result.output or "+- id: notes" in result.output
    assert setup.files() == before


# ── restore ───────────────────────────────────────────────────────────────────
def test_restore_defaults_to_the_original_and_leaves_the_policy_alone(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    original = setup.client.read_bytes()
    assert setup.adopt().exit_code == 0
    setup.write_client({"veilgate": setup.servers()["veilgate"], "mail": MAIL})
    assert setup.adopt().exit_code == 0
    policy_before = setup.policy.read_bytes()
    rewired = setup.client.read_bytes()

    result = setup.adopt("--restore")
    assert result.exit_code == 0, result.output
    assert setup.client.read_bytes() == original
    assert setup.policy.read_bytes() == policy_before
    assert "notes" in result.output
    assert any(b.read_bytes() == rewired for b in list_backups(setup.client)), "the config it replaced was saved first"


def test_restore_from_a_chosen_backup(setup: Setup) -> None:
    setup.write_client({"notes": NOTES})
    assert setup.adopt().exit_code == 0
    setup.write_client({"veilgate": setup.servers()["veilgate"], "mail": MAIL})
    assert setup.adopt().exit_code == 0
    second = list_backups(setup.client)[1]
    assert setup.adopt("--restore", "--backup", str(second)).exit_code == 0
    assert list(setup.servers()) == ["veilgate", "mail"]


def test_restore_without_a_backup_or_with_a_bad_one_changes_nothing(setup: Setup, tmp_path: Path) -> None:
    setup.write_client({"notes": NOTES})
    before = setup.files()
    assert setup.adopt("--restore").exit_code == 1
    bad = tmp_path / "bad.json"
    bad.write_text("not json", encoding="utf-8")
    before[bad.name] = bad.read_bytes()
    assert setup.adopt("--restore", "--backup", str(bad)).exit_code == 1
    assert setup.files() == before


def test_adopt_then_restore_then_adopt_again_round_trips(setup: Setup) -> None:
    setup.write_client({"notes": NOTES, "mail": MAIL})
    original = setup.client.read_bytes()
    assert setup.adopt().exit_code == 0
    assert setup.adopt("--restore").exit_code == 0
    assert setup.client.read_bytes() == original
    assert setup.adopt().exit_code == 0
    assert [u["id"] for u in setup.upstreams()] == ["notes", "mail"], "the policy still has them once"


# ── Claude Code project scope (.mcp.json in the project root) ─────────────────
def test_a_claude_code_project_mcp_json_adopts_and_restores(tmp_path: Path) -> None:
    project = Setup(tmp_path, name=".mcp.json")
    project.write_client({"notes": {"type": "stdio", **NOTES}, "mail": {"type": "stdio", **MAIL}})
    original = project.client.read_bytes()
    assert project.adopt().exit_code == 0
    assert list(project.servers()) == ["veilgate"]
    assert [u["id"] for u in project.upstreams()] == ["notes", "mail"]
    assert [b.name.startswith(".mcp.veilgate.bak.") and b.name.endswith(".json") for b in list_backups(project.client)] == [True]
    assert project.adopt("--restore").exit_code == 0
    assert project.client.read_bytes() == original
