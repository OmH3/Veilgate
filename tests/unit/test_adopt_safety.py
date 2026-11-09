"""`veilgate adopt`: policy comments survive, interrupted and concurrent runs lose nothing, backups and restore are safe (W1 review).

Synthetic configs only, in tmp_path.
"""

import json
import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from veilgate.adopt import (
    AdoptionPlan,
    adoption_lock,
    apply_plan,
    atomic_write,
    list_backups,
    plan_adoption,
    write_backup,
)
from veilgate.cli import app
from veilgate.exceptions import ConfigError

runner = CliRunner()
SRC = Path(__file__).resolve().parents[2] / "src"

NOTES = {"command": "python", "args": ["notes.py"]}
MAIL = {"command": "python", "args": ["mail.py"], "env": {"MAIL_PASSWORD": "synthetic-secret-value"}}


class Project:
    def __init__(self, tmp_path: Path, policy_text: str | None = None, name: str = "mcp.json") -> None:
        self.dir = tmp_path
        self.client = tmp_path / name
        self.policy = tmp_path / "policy.yaml"
        if policy_text is not None:
            self.policy.write_bytes(policy_text.encode("utf-8"))

    def write_client(self, servers: dict[str, object]) -> None:
        gateway = {"command": "uvx", "args": ["veilgate", "run", "--config", str(self.policy.resolve())]}
        self.client.write_text(json.dumps({"mcpServers": {"veilgate": gateway, **servers}}, indent=2), encoding="utf-8")

    def cli(self, *extra: str) -> object:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.dir.iterdir()}


COMMENTED = """# My policy, hand written. Do not lose this header.
version: '1'   # schema version
extends: strict

# who may call what
protect:
  - salary   # keep
  - ssn

upstreams:
  # the notes server
  - id: notes   # inline comment
    transport: stdio
    command: python
    args: [notes.py]

# trailing section
drop: [debug]   # last key
"""

LAYOUTS = {
    "block_list_at_column_0": COMMENTED.replace("upstreams:\n  # the notes server\n  - id: notes", "upstreams:\n# the notes server\n- id: notes").replace(
        "    transport: stdio\n    command: python\n    args: [notes.py]", "  transport: stdio\n  command: python\n  args: [notes.py]"
    ),
    "indented_block_list": COMMENTED,
    "empty_flow_list_with_comment": "# header\nextends: strict\nupstreams: []   # none yet\n\n# after\nprotect: [ssn]   # keep\n",
    "empty_null_key": "# header\nextends: strict\nupstreams:\n# nothing here yet\n\nprotect: [ssn]   # keep\n",
    "key_absent": "# header\nextends: strict   # base\n\n# who is protected\nprotect: [ssn]   # keep\n",
    "key_absent_no_trailing_newline": "# header\nextends: strict   # base",
    "comments_only": "# nothing configured yet\n# add things below\n",
    "crlf_line_endings": COMMENTED.replace("\n", "\r\n"),
}


def lines_of(text: str) -> list[str]:
    return text.replace("\r\n", "\n").split("\n")


def is_subsequence(original: list[str], result: list[str]) -> bool:
    it = iter(result)
    return all(line in it for line in original)


# ── comments and layout survive ───────────────────────────────────────────────
@pytest.mark.parametrize("layout", LAYOUTS)
def test_adopting_into_a_commented_policy_keeps_every_comment_and_line(tmp_path: Path, layout: str) -> None:
    text = LAYOUTS[layout]
    project = Project(tmp_path, text)
    project.write_client({"mail": MAIL})
    assert project.cli().exit_code == 0

    new_text = project.policy.read_bytes().decode("utf-8")
    kept = [line for line in lines_of(text) if not line.startswith("upstreams:")]
    assert is_subsequence(kept, lines_of(new_text)), "every original line is still there, in order"
    comments = [line[line.index("#") :] for line in lines_of(text) if "#" in line]
    assert all(comment in new_text for comment in comments), "every comment is still there"
    if "\r\n" in text:
        assert "\n" not in new_text.replace("\r\n", ""), "line endings stay CRLF"

    before = yaml.safe_load(text) or {}
    after = yaml.safe_load(new_text)
    assert [u["id"] for u in after["upstreams"]][-1] == "mail"
    assert re.fullmatch(r"[A-Z2-7]{8}", after["secrets_scope"]), "the client's env values moved out of the policy, so the policy got a secrets scope"
    assert {k: v for k, v in after.items() if k not in ("upstreams", "secrets_scope")} == {k: v for k, v in before.items() if k != "upstreams"}
    assert after["upstreams"][:-1] == (before.get("upstreams") or [])


def test_a_second_adoption_keeps_the_comments_the_first_one_kept(tmp_path: Path) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"mail": MAIL})
    assert project.cli().exit_code == 0
    project.write_client({"extra": {"command": "python", "args": ["extra.py"]}})
    assert project.cli().exit_code == 0
    text = project.policy.read_text(encoding="utf-8")
    assert is_subsequence(lines_of(COMMENTED), lines_of(text))
    assert [u["id"] for u in yaml.safe_load(text)["upstreams"]] == ["notes", "mail", "extra"]


UNSUPPORTED = {
    "flow_list_with_items": "extends: strict\nupstreams: [{id: notes, command: python}]\n",
    "anchored_list": "extends: strict\nupstreams: &ups\n  - id: notes\n    command: python\n",
    "duplicate_keys": "upstreams: []\nupstreams: []\n",
    "flow_mapping_document": "{}\n",
    "quoted_key": "'upstreams':\n  - id: notes\n    command: python\n",
}


@pytest.mark.parametrize("layout", UNSUPPORTED)
def test_a_layout_that_cannot_be_edited_safely_is_refused_and_left_alone(tmp_path: Path, layout: str) -> None:
    project = Project(tmp_path, UNSUPPORTED[layout])
    project.write_client({"mail": MAIL})
    before = project.files()
    result = project.cli()
    assert result.exit_code == 1
    assert project.files() == before, "nothing was rewritten, no backup was made"


# ── interrupted writes ────────────────────────────────────────────────────────
def test_a_crash_while_writing_a_backup_leaves_no_partial_backup_and_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"mail": MAIL})
    before = project.files()

    def fail(_fd: int) -> None:
        raise OSError("synthetic crash during the backup write")

    monkeypatch.setattr("veilgate.adopt.os.fsync", fail)
    assert project.cli().exit_code == 1
    assert project.files() == before, "no partial backup, no temp file, no changed file"


def test_orphan_temp_files_from_an_earlier_crash_do_not_disturb_adoption_or_restore(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    original = project.client.read_bytes()
    (tmp_path / "mcp.json.abc123.tmp").write_text("half written", encoding="utf-8")
    assert project.cli().exit_code == 0
    assert len(list_backups(project.client)) == 1
    assert project.cli("--restore").exit_code == 0
    assert project.client.read_bytes() == original


def test_a_truncated_oldest_backup_is_refused_by_restore_and_a_good_one_can_be_chosen(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    original = project.client.read_bytes()
    assert project.cli().exit_code == 0
    good = list_backups(project.client)[0]
    (tmp_path / "mcp.veilgate.bak.00000000T000000000000Z.json").write_text('{"mcpServers": {"no', encoding="utf-8")
    assert list_backups(project.client)[0].name.startswith("mcp.veilgate.bak.0000")

    rewired = project.client.read_bytes()
    result = project.cli("--restore")
    assert result.exit_code == 1
    assert "00000000T000000000000Z" in result.output
    assert project.client.read_bytes() == rewired, "a refused restore changes nothing"
    assert project.cli("--restore", "--backup", str(good)).exit_code == 0
    assert project.client.read_bytes() == original


def test_restore_warns_when_the_backup_is_itself_a_rewired_config(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({})
    legacy = project.client.with_suffix(".veilgate.bak.json")
    legacy.write_bytes(project.client.read_bytes())
    result = project.cli("--restore")
    assert result.exit_code == 0
    assert "Warning" in result.output
    assert "no servers besides" in result.output


def test_backups_with_the_same_timestamp_never_overwrite_each_other(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Fixed(datetime):
        @classmethod
        def now(cls, _tz: object = None) -> "Fixed":
            return cls(2026, 1, 1, tzinfo=UTC)

    monkeypatch.setattr("veilgate.adopt.datetime", Fixed)
    target = tmp_path / "mcp.json"
    target.write_text("{}", encoding="utf-8")
    written = [write_backup(target, f"copy {i}".encode()) for i in range(3)]
    assert len(set(written)) == 3
    assert [p.read_text(encoding="utf-8") for p in written] == ["copy 0", "copy 1", "copy 2"]
    assert not list(tmp_path.glob("*.tmp"))


def test_repeated_restores_keep_every_config_they_replaced(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    assert project.cli().exit_code == 0
    for _ in range(3):
        assert project.cli("--restore").exit_code == 0
        assert project.cli().exit_code == 0
    assert len(list_backups(project.client)) == 1 + 3 + 3


# ── concurrency ───────────────────────────────────────────────────────────────
@pytest.mark.parametrize("command", [[], ["--restore"]])
def test_a_held_lock_refuses_adopt_and_restore_without_changing_anything(tmp_path: Path, command: list[str]) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    before = project.files()
    with adoption_lock(project.client, project.policy):
        locked = project.files()
        result = project.cli(*command)
    assert result.exit_code == 1
    assert ".veilgate.lock" in result.output
    assert {k: v for k, v in locked.items() if not k.endswith(".lock")} == before
    assert project.files() == before, "the lock is released and nothing else changed"


def test_the_lock_is_released_after_success_and_after_a_refusal(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    assert project.cli().exit_code == 0
    assert not list(tmp_path.glob("*.lock"))
    project.write_client({"notes": {"command": "python", "args": ["a_different_notes.py"]}})
    assert project.cli().exit_code == 1, "same id as an existing upstream, different definition"
    assert not list(tmp_path.glob("*.lock"))


def test_a_file_changed_after_the_plan_was_made_is_not_overwritten(tmp_path: Path) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"mail": MAIL})
    client_bytes = project.client.read_bytes()
    policy_bytes = project.policy.read_bytes()
    plan = plan_adoption(json.loads(client_bytes), policy_bytes.decode("utf-8"), project.policy)
    assert isinstance(plan, AdoptionPlan)
    project.policy.write_text(COMMENTED + "# edited by someone else meanwhile\n", encoding="utf-8")
    before = project.files()
    with pytest.raises(ConfigError, match="changed while adopting"):
        apply_plan(plan, project.client, project.policy, client_bytes, policy_bytes)
    assert project.files() == before

    project.policy.write_bytes(policy_bytes)
    project.client.write_text(client_bytes.decode("utf-8") + " ", encoding="utf-8")
    before = project.files()
    with pytest.raises(ConfigError, match="changed while adopting"):
        apply_plan(plan, project.client, project.policy, client_bytes, policy_bytes)
    assert project.files() == before


RACER = """
import sys, time
import keyring, keyring.backends.fail
keyring.set_keyring(keyring.backends.fail.Keyring())  # a test process must never touch the real OS keyring
from pathlib import Path
from veilgate.adopt import run_adoption
from veilgate.exceptions import ConfigError
client, policy, go = map(Path, sys.argv[1:4])
while not go.exists():
    time.sleep(0.01)
try:
    plan, backups = run_adoption(client, policy)
    print("ADOPTED" if plan.client_text is not None else "NOTHING", len(backups))
except ConfigError as e:
    print("LOCKED" if "holds" in str(e) else "ERROR " + str(e))
"""


def test_simultaneous_adoptions_of_one_client_adopt_once_and_lose_nothing(tmp_path: Path) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"notes": NOTES, "mail": MAIL, "calendar": {"command": "python", "args": ["cal.py"]}})
    original = project.client.read_bytes()
    go = tmp_path / "go.flag"
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONDONTWRITEBYTECODE": "1"}
    procs = [
        subprocess.Popen([sys.executable, "-c", RACER, str(project.client), str(project.policy), str(go)], env=env, stdout=subprocess.PIPE, text=True)
        for _ in range(4)
    ]
    time.sleep(0.5)
    go.write_text("go", encoding="utf-8")
    outputs = [p.communicate(timeout=120)[0].strip() for p in procs]

    assert all(o.startswith(("ADOPTED", "NOTHING", "LOCKED")) for o in outputs), outputs
    assert sum(o.startswith("ADOPTED") for o in outputs) == 1, outputs
    ids = [u["id"] for u in yaml.safe_load(project.policy.read_text(encoding="utf-8"))["upstreams"]]
    assert ids == ["notes", "mail", "calendar"], "each server once, none lost"
    assert list(json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"]) == ["veilgate"]
    assert [b.read_bytes() for b in list_backups(project.client)] == [original], "exactly one backup, of the original"
    assert is_subsequence(lines_of(COMMENTED), lines_of(project.policy.read_text(encoding="utf-8")))
    assert not list(tmp_path.glob("*.lock")) and not list(tmp_path.glob("*.tmp"))


# ── a refused replace never costs the user's file (T16) ───────────────────────
# T16: in one full run a racer died with `PermissionError: [WinError 5]` at os.replace. The race could not be reproduced (0 of 48 loaded runs),
# but the mechanism can: on Windows a program that has the target open without delete sharing (a scanner, an indexer, a gateway re-reading its
# policy) makes the replace fail. That is a refusal, not a retry: the old file survives byte for byte and nothing is left beside it.
def test_a_refused_replace_leaves_the_target_untouched_and_no_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "mcp.json"
    target.write_bytes(b'{"original": true}')

    def refuse(*_: Any) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(ConfigError, match="not changed and nothing was lost"):
        atomic_write(target, b'{"new": true}')
    assert target.read_bytes() == b'{"original": true}'
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.skipif(sys.platform != "win32", reason="POSIX lets a file be replaced while another program has it open")
def test_a_reader_holding_the_target_open_refuses_the_replace_on_windows(tmp_path: Path) -> None:
    target = tmp_path / "mcp.json"
    target.write_bytes(b'{"original": true}')
    # Python opens without FILE_SHARE_DELETE, like most programs that merely read
    with target.open("rb"), pytest.raises(ConfigError) as refused:
        atomic_write(target, b'{"new": true}')
    assert isinstance(refused.value.__cause__, PermissionError) and refused.value.__cause__.winerror == 5  # type: ignore[attr-defined]
    assert "another program probably has it open" in str(refused.value)
    assert target.read_bytes() == b'{"original": true}'
    assert list(tmp_path.iterdir()) == [target]
    atomic_write(target, b'{"new": true}')  # once the reader is gone the same write goes through
    assert target.read_bytes() == b'{"new": true}'


# ── secrets are not printed ───────────────────────────────────────────────────
def test_a_dry_run_does_not_print_env_values(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"mail": MAIL})
    before = project.files()
    result = project.cli("--dry-run")
    assert result.exit_code == 0
    assert "MAIL_PASSWORD" in result.output
    assert "synthetic-secret-value" not in result.output
    assert project.files() == before


# ── lock release and contention on Windows (found by a stress run) ────────────
def test_releasing_the_lock_survives_a_contender_reading_it_at_that_moment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows refuses to delete a file another process has open; a contender opens the lock file to name its holder."""
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    real_unlink = Path.unlink
    calls = {"count": 0}

    def sharing_violation_twice(self: Path, missing_ok: bool = False) -> None:
        if self.name.endswith(".veilgate.lock"):
            calls["count"] += 1
            if calls["count"] <= 2:
                raise PermissionError(32, "The process cannot access the file because it is being used by another process")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", sharing_violation_twice)
    result = project.cli()
    assert result.exit_code == 0, result.output
    assert calls["count"] >= 3, "the delete was retried"
    assert not list(tmp_path.glob("*.lock")), "no stale lock is left behind"


def test_a_lock_that_cannot_be_released_is_reported_with_its_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_unlink = Path.unlink

    def always_refused(self: Path, missing_ok: bool = False) -> None:
        if self.name.endswith(".veilgate.lock"):
            raise PermissionError(32, "in use")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr("veilgate.adopt.time.sleep", lambda _seconds: None)
    monkeypatch.setattr(Path, "unlink", always_refused)
    with pytest.raises(PermissionError), adoption_lock(tmp_path / "mcp.json"):
        pass
    monkeypatch.undo()
    for stale in tmp_path.glob("*.lock"):
        stale.unlink()


def test_a_contender_that_cannot_read_the_lock_still_gets_the_refusal_not_a_crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    real_read_text = Path.read_text

    def vanished(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name.endswith(".veilgate.lock"):
            raise FileNotFoundError(2, "gone")
        return real_read_text(self, *args, **kwargs)

    with adoption_lock(project.client, project.policy):
        monkeypatch.setattr(Path, "read_text", vanished)
        result = project.cli()
    assert result.exit_code == 1
    assert "Another adopt or restore holds" in result.output and "unknown" in result.output


# ── T16: a refused client write is a clean error, with no retry and no loss ─────────
def _refuse_for(monkeypatch: pytest.MonkeyPatch, *names: str, times: int | None = None) -> list[str]:
    """Make os.replace refuse (Access is denied) when the destination is one of `names`; returns the destinations it refused."""
    real, refused = os.replace, []

    def replace(src: Any, dst: Any) -> None:
        if Path(dst).name in names and (times is None or len(refused) < times):
            refused.append(Path(dst).name)
            raise PermissionError(13, "Access is denied")
        real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    return refused


def test_adopt_with_the_client_file_held_open_ends_cleanly_with_the_policy_put_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"notes": NOTES, "mail": MAIL})
    before = project.files()
    refused = _refuse_for(monkeypatch, project.client.name)
    result = project.cli("--no-keyring")
    assert result.exit_code != 0 and result.exception is None or isinstance(result.exception, SystemExit)  # type: ignore[attr-defined]
    assert "another program probably has it open" in result.output and "Traceback" not in result.output  # type: ignore[attr-defined]
    assert "put back as it was" in result.output  # type: ignore[attr-defined]
    assert refused == [project.client.name], "one refused write, no retry"
    after = project.files()
    assert after["policy.yaml"] == before["policy.yaml"] and after[project.client.name] == before[project.client.name], "both files byte-identical"
    assert not list(tmp_path.glob("*.lock")) and not list(tmp_path.glob("*.tmp"))
    assert len(list_backups(project.client)) == 1, "the backup made before the write remains"


def test_a_new_policy_created_by_the_refused_adopt_is_removed_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path)  # no policy yet
    project.write_client({"notes": NOTES})
    original = project.client.read_bytes()
    _refuse_for(monkeypatch, project.client.name)
    result = project.cli("--no-keyring")
    assert result.exit_code != 0  # type: ignore[attr-defined]
    assert not project.policy.exists() and project.client.read_bytes() == original


def test_when_the_policy_cannot_be_put_back_it_says_so_and_keeps_the_stored_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"notes": NOTES, "mail": MAIL})
    original_client, original_policy = project.client.read_bytes(), project.policy.read_bytes()
    stored: list[object] = []
    from veilgate import adopt as adopt_module

    monkeypatch.setattr(adopt_module, "remove_secrets", lambda s, _store: stored.append(s))
    refused: list[str] = []
    # the first policy write goes through; the SECOND policy write (the undo) and the client write are refused
    seen = {"policy": 0}
    real = os.replace

    def replace(src: Any, dst: Any) -> None:
        if Path(dst).name == project.policy.name:
            seen["policy"] += 1
            if seen["policy"] >= 2:
                raise PermissionError(13, "Access is denied")
            real(src, dst)
        elif Path(dst).name == project.client.name:
            refused.append(Path(dst).name)
            raise PermissionError(13, "Access is denied")
        else:
            real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    result = project.cli("--no-keyring")
    assert result.exit_code != 0 and "could not be put back" in result.output and "Running the same command again is safe" in result.output  # type: ignore[attr-defined]
    assert project.client.read_bytes() == original_client, "the client config is untouched"
    assert project.policy.read_bytes() != original_policy, "the policy still lists the new upstreams, as the message says"
    assert stored == [], "secrets the policy refers to are not removed"
    monkeypatch.undo()
    again = project.cli("--no-keyring")  # nothing is lost: running again completes the adoption
    assert again.exit_code == 0  # type: ignore[attr-defined]
    assert list(json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"]) == ["veilgate"]


def test_restore_with_the_client_file_held_open_ends_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"notes": NOTES})
    assert project.cli("--no-keyring").exit_code == 0  # type: ignore[attr-defined]
    adopted = project.client.read_bytes()
    _refuse_for(monkeypatch, project.client.name)
    result = runner.invoke(app, ["adopt", "--mcp-json", str(project.client), "-o", str(project.policy), "--restore"])
    assert result.exit_code != 0 and "another program probably has it open" in result.output and "Traceback" not in result.output
    assert project.client.read_bytes() == adopted


def test_a_policy_changed_by_someone_else_meanwhile_is_not_overwritten_by_the_undo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"calendar": {"command": "python", "args": ["cal.py"]}})  # a server the policy does not list yet, so the policy is rewritten
    real = os.replace

    def replace(src: Any, dst: Any) -> None:
        if Path(dst).name == project.client.name:
            project.policy.write_bytes(b"# edited by someone else\nversion: '1'\n")  # between our policy write and our client write
            raise PermissionError(13, "Access is denied")
        real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    result = project.cli("--no-keyring")
    assert result.exit_code != 0 and "changed in the meantime and was left alone" in result.output  # type: ignore[attr-defined]
    assert project.policy.read_bytes() == b"# edited by someone else\nversion: '1'\n"
