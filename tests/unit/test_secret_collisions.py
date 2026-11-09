"""W7 follow-up: secret-reference collisions are refused before anything is written, independent projects never share or overwrite each other's
secrets, and a rollback never touches a secret that existed before. Every test uses an isolated in-memory keyring (conftest.py); synthetic secrets.
"""

import json
from pathlib import Path
from typing import Any

import keyring.errors
import pytest
import yaml
from _helpers.memory_keyring import MemoryKeyring
from typer.testing import CliRunner

from veilgate.adopt import run_adoption
from veilgate.cli import app
from veilgate.config.policy_loader import PolicyLoader
from veilgate.exceptions import ConfigError
from veilgate.exceptions.types import UpstreamUnavailableError
from veilgate.services.upstream_registry import UpstreamRegistry
from veilgate.upstream_secrets import SERVICE, SecretStore

runner = CliRunner()
HOST = "mail.example.invalid"
PASSWORD_A = "synthetic-project-a-password-111"
PASSWORD_B = "synthetic-project-b-password-222"
EXISTING = "synthetic-existing-secret-999"
ALL_VALUES = [HOST, PASSWORD_A, PASSWORD_B, EXISTING, "synthetic-a-111", "synthetic-b-222", "synthetic-race-value"]


def mail(password: str, **extra_env: str) -> dict[str, object]:
    return {"command": "python", "args": ["mail.py"], "env": {"MAIL_HOST": HOST, "MAIL_PASSWORD": password, **extra_env}}


class Project:
    def __init__(self, tmp_path: Path, name: str, servers: dict[str, object]) -> None:
        self.dir = tmp_path / name
        self.dir.mkdir()
        self.client = self.dir / ".mcp.json"
        self.policy = self.dir / "policy.yaml"
        self.client.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")

    def adopt(self, *extra: str) -> Any:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def scope(self) -> str:
        return str(yaml.safe_load(self.policy.read_text(encoding="utf-8"))["secrets_scope"])

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.dir.iterdir()}

    def environment(self, upstream_id: str = "mail") -> dict[str, str]:
        """What the registry would put in the upstream's environment, resolved from the keyring and the environment."""
        policy = PolicyLoader(policy_path=self.policy).load()
        spec = next(u for u in policy.upstreams if u.id == upstream_id)
        return UpstreamRegistry(policy)._build_safe_env(spec)


def assert_no_value(text: str) -> None:
    for value in ALL_VALUES:
        assert value not in text, f"a secret value appears in: {text[:200]}"


def force_scope(monkeypatch: pytest.MonkeyPatch, scope: str = "TESTSCOP") -> str:
    monkeypatch.setattr("veilgate.adopt.new_scope", lambda: scope)
    return scope


# ── collisions are refused before any write ───────────────────────────────────
@pytest.mark.parametrize("extra", [[], ["--no-keyring"]])
def test_env_names_that_normalise_to_one_variable_are_refused_in_both_modes(tmp_path: Path, in_memory_keyring: MemoryKeyring, extra: list[str]) -> None:
    project = Project(tmp_path, "p", {"mail": {"command": "python", "args": ["mail.py"], "env": {"API-KEY": "synthetic-a-111", "API_KEY": "synthetic-b-222"}}})
    before = project.files()
    result = project.adopt(*extra)
    assert result.exit_code == 1, result.output
    assert "mail/env/API-KEY" in result.output and "mail/env/API_KEY" in result.output and "would all use the environment variable VEILGATE_" in result.output
    assert in_memory_keyring.entries == {} and project.files() == before
    assert_no_value(result.output)


@pytest.mark.parametrize(
    ("servers", "fragment"),
    [
        ({"docs": {"type": "http", "url": "https://remote.example.invalid/mcp", "headers": {"Authorization": "Bearer x", "authorization": "Bearer y"}}}, "headers names that differ only by case"),
        ({"mail": {"command": "python", "args": ["m.py"], "env": {"Path": "a", "PATH": "b"}}}, "env names that differ only by case"),
    ],
)
def test_names_that_differ_only_by_case_are_refused(tmp_path: Path, in_memory_keyring: MemoryKeyring, servers: dict[str, object], fragment: str) -> None:
    project = Project(tmp_path, "p", servers)
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1 and fragment in result.output
    assert in_memory_keyring.entries == {} and project.files() == before


def test_a_collision_with_a_reference_already_in_the_policy_is_refused(tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    force_scope(monkeypatch, "ABCD2345")
    project = Project(tmp_path, "p", {"mail": {"command": "python", "args": ["mail.py"], "env": {"API-KEY": "synthetic-a-111"}}})
    project.policy.write_text(
        "version: '1'\nextends: recommended\nsecrets_scope: ABCD2345\nupstreams:\n  - id: old\n    command: python\n    args: [old.py]\n"
        "    env:\n      OTHER: ${VEILGATE_ABCD2345_MAIL_ENV_API_KEY}\n",
        encoding="utf-8",
    )
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1 and "would all use the environment variable VEILGATE_ABCD2345_MAIL_ENV_API_KEY" in result.output
    assert in_memory_keyring.entries == {} and project.files() == before


def test_a_keyring_entry_that_holds_another_value_is_refused_and_left_untouched(tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    scope = force_scope(monkeypatch)
    in_memory_keyring.entries[(SERVICE, f"{scope}/mail/env/MAIL_PASSWORD")] = EXISTING
    in_memory_keyring.entries[(SERVICE, "unrelated/entry")] = "synthetic-unrelated-value"
    project = Project(tmp_path, "p", {"mail": mail(PASSWORD_A)})
    before_files, before_entries = project.files(), dict(in_memory_keyring.entries)
    result = project.adopt()
    assert result.exit_code == 1 and f"already holds a different value for '{scope}/mail/env/MAIL_PASSWORD'" in result.output
    assert in_memory_keyring.entries == before_entries, "nothing was overwritten and nothing was added"
    assert project.files() == before_files
    assert_no_value(result.output)


# ── rollback preserves what was there before ──────────────────────────────────
def test_an_entry_that_already_holds_the_same_value_is_not_rewritten_and_survives_a_rollback(
    tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = force_scope(monkeypatch)
    in_memory_keyring.entries[(SERVICE, f"{scope}/mail/env/MAIL_HOST")] = HOST
    in_memory_keyring.entries[(SERVICE, "unrelated/entry")] = "synthetic-unrelated-value"
    writes: list[str] = []
    real_set = MemoryKeyring.set_password

    def counting(self: MemoryKeyring, service: str, username: str, password: str) -> None:
        writes.append(username)
        real_set(self, service, username, password)

    monkeypatch.setattr(MemoryKeyring, "set_password", counting)
    project = Project(tmp_path, "p", {"mail": mail(PASSWORD_A)})
    monkeypatch.setattr("veilgate.adopt.apply_plan", lambda *_a, **_k: (_ for _ in ()).throw(OSError("synthetic disk failure")))
    result = project.adopt()
    assert result.exit_code == 1
    assert writes == [f"{scope}/mail/env/MAIL_PASSWORD"], "only the missing value was written; the existing one was left alone"
    assert in_memory_keyring.entries == {(SERVICE, f"{scope}/mail/env/MAIL_HOST"): HOST, (SERVICE, "unrelated/entry"): "synthetic-unrelated-value"}, (
        "the rollback removed what this run created and kept every entry that was there before"
    )


def test_a_failure_part_way_keeps_pre_existing_entries_and_removes_only_the_created_ones(
    tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = force_scope(monkeypatch)
    in_memory_keyring.entries[(SERVICE, f"{scope}/mail/env/MAIL_HOST")] = HOST  # pre-existing, identical
    in_memory_keyring.entries[(SERVICE, "unrelated/entry")] = "synthetic-unrelated-value"
    project = Project(tmp_path, "p", {"mail": mail(PASSWORD_A, MAIL_USER="synthetic-user")})
    real_set = MemoryKeyring.set_password

    def refuse_the_last(self: MemoryKeyring, service: str, username: str, password: str) -> None:
        if username.endswith("MAIL_USER"):
            raise keyring.errors.PasswordSetError("locked")
        real_set(self, service, username, password)

    monkeypatch.setattr(MemoryKeyring, "set_password", refuse_the_last)
    before_files = project.files()
    result = project.adopt()
    assert result.exit_code == 1 and "Nothing was changed" in result.output
    assert in_memory_keyring.entries == {(SERVICE, f"{scope}/mail/env/MAIL_HOST"): HOST, (SERVICE, "unrelated/entry"): "synthetic-unrelated-value"}
    assert project.files() == before_files


def test_an_entry_that_appears_between_the_plan_and_the_store_is_not_overwritten_and_not_deleted(
    tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = force_scope(monkeypatch)
    project = Project(tmp_path, "p", {"mail": mail(PASSWORD_A)})
    before_files = project.files()
    raced = (SERVICE, f"{scope}/mail/env/MAIL_PASSWORD")

    def another_process_stores_a_value(_plan: Any) -> None:
        in_memory_keyring.entries[raced] = "synthetic-race-value"

    with pytest.raises(ConfigError, match="already holds a different value"):
        run_adoption(project.client, project.policy, before_write=another_process_stores_a_value, secret_store=SecretStore())
    assert in_memory_keyring.entries == {raced: "synthetic-race-value"}, "the raced entry is intact and the value stored before it was removed"
    assert project.files() == before_files


# ── two independent projects with the same upstream id ────────────────────────
def test_two_projects_with_the_same_upstream_id_and_different_credentials_never_share_or_overwrite(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    a = Project(tmp_path, "project_a", {"mail": mail(PASSWORD_A)})
    b = Project(tmp_path, "project_b", {"mail": mail(PASSWORD_B)})
    assert a.adopt().exit_code == 0
    after_a = dict(in_memory_keyring.entries)
    result_b = b.adopt()
    assert result_b.exit_code == 0, result_b.output
    assert a.scope() != b.scope()
    assert len(in_memory_keyring.entries) == 4, "each project has its own two entries"
    assert {k: v for k, v in in_memory_keyring.entries.items() if k in after_a} == after_a, "adopting project B changed none of project A's entries"
    assert a.environment()["MAIL_PASSWORD"] == PASSWORD_A and b.environment()["MAIL_PASSWORD"] == PASSWORD_B
    assert_no_value(a.policy.read_text(encoding="utf-8") + b.policy.read_text(encoding="utf-8") + result_b.output)


def test_a_project_whose_secret_is_missing_fails_closed_and_never_falls_back_to_the_other_projects(tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    a = Project(tmp_path, "project_a", {"mail": mail(PASSWORD_A)})
    b = Project(tmp_path, "project_b", {"mail": mail(PASSWORD_B)})
    assert a.adopt().exit_code == 0 and b.adopt().exit_code == 0
    for key in [k for k in in_memory_keyring.entries if k[1].startswith(b.scope())]:
        del in_memory_keyring.entries[key]
    with pytest.raises(UpstreamUnavailableError) as raised:
        b.environment()
    assert "cannot start" in raised.value.safe_message and b.scope() in raised.value.safe_message and a.scope() not in raised.value.safe_message
    assert a.environment()["MAIL_PASSWORD"] == PASSWORD_A, "project A is unaffected"
    # the environment fallback is namespaced too: project A's variables do not satisfy project B
    for key, value in ((f"VEILGATE_{a.scope()}_MAIL_ENV_MAIL_PASSWORD", PASSWORD_A), (f"VEILGATE_{a.scope()}_MAIL_ENV_MAIL_HOST", HOST)):
        monkeypatch.setenv(key, value)
    with pytest.raises(UpstreamUnavailableError):
        b.environment()


def test_in_the_environment_fallback_two_projects_name_different_variables(tmp_path: Path) -> None:
    a = Project(tmp_path, "project_a", {"mail": mail(PASSWORD_A)})
    b = Project(tmp_path, "project_b", {"mail": mail(PASSWORD_B)})
    assert a.adopt("--no-keyring").exit_code == 0 and b.adopt("--no-keyring").exit_code == 0
    refs_a = yaml.safe_load(a.policy.read_text(encoding="utf-8"))["upstreams"][0]["env"]
    refs_b = yaml.safe_load(b.policy.read_text(encoding="utf-8"))["upstreams"][0]["env"]
    assert set(refs_a.values()).isdisjoint(refs_b.values())
    assert all(value.startswith("${VEILGATE_") for value in (*refs_a.values(), *refs_b.values()))


# ── the scope stays with the policy ───────────────────────────────────────────
def test_the_scope_is_written_once_and_reused_for_later_servers(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path, "p", {"mail": mail(PASSWORD_A)})
    assert project.adopt().exit_code == 0
    scope = project.scope()
    project.client.write_text(json.dumps({"mcpServers": {"mail": mail(PASSWORD_A), "docs": {"type": "http", "url": "https://remote.example.invalid/mcp", "headers": {"X-Key": "synthetic-docs-key"}}}}), encoding="utf-8")
    assert project.adopt().exit_code == 0
    assert project.scope() == scope
    assert (SERVICE, f"{scope}/docs/header/X-Key") in in_memory_keyring.entries
    assert not [k for k in in_memory_keyring.entries if not k[1].startswith(scope)]


def test_an_existing_policy_without_a_scope_gets_one_and_keeps_its_comments(tmp_path: Path) -> None:
    project = Project(tmp_path, "p", {"mail": mail(PASSWORD_A)})
    original = "# my policy\nversion: '1'\nextends: strict   # base\nprotect: [mine]\n"
    project.policy.write_text(original, encoding="utf-8")
    assert project.adopt().exit_code == 0
    text = project.policy.read_text(encoding="utf-8")
    assert all(line in text.split("\n") for line in original.split("\n") if line)
    assert project.scope() and "secrets_scope:" in text
