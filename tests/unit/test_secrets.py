"""W7: secrets live in the OS keyring (or are referenced from the environment), never in the policy in plaintext; unresolved ones fail
clearly and closed; no report, log or audit text carries a value. Synthetic secrets only; every test runs on the in-memory keyring from
conftest.py (never the real one).
"""

import json
import logging
import re
from pathlib import Path
from typing import Any

import keyring
import keyring.backends.fail
import keyring.errors
import pytest
import yaml
from _helpers.memory_keyring import MemoryKeyring
from typer.testing import CliRunner

from veilgate.cli import app
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import UpstreamSpec, VeilgatePolicy
from veilgate.config.settings import VeilgateSettings
from veilgate.exceptions.types import UpstreamUnavailableError
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext
from veilgate.services.upstream_registry import UpstreamRegistry
from veilgate.upstream_secrets import (
    SERVICE,
    SecretError,
    SecretStore,
    env_var_for,
    has_unsupported_reference_form,
    new_scope,
    resolve_mapping,
    resolve_value,
    secret_name,
)

runner = CliRunner()
PASSWORD = "synthetic-mail-pass-123"
HOST = "mail.example.invalid"
TOKEN = "synthetic-bearer-token-not-real"
URL = "https://remote.example.invalid/mcp"
MAIL = {"command": "python", "args": ["mail.py"], "env": {"MAIL_HOST": HOST, "MAIL_PASSWORD": PASSWORD}}
REMOTE = {"type": "http", "url": URL, "headers": {"Authorization": f"Bearer {TOKEN}", "X-Region": "eu"}}
SECRETS = [PASSWORD, TOKEN]


# ── references and resolution ─────────────────────────────────────────────────
def test_names_and_variables() -> None:
    assert secret_name("K3M9XQ2P", "mail", "env", "MAIL_PASSWORD") == "K3M9XQ2P/mail/env/MAIL_PASSWORD"
    assert env_var_for("K3M9XQ2P/mail/env/MAIL_PASSWORD") == "VEILGATE_K3M9XQ2P_MAIL_ENV_MAIL_PASSWORD"
    assert env_var_for("K3M9XQ2P/docs/header/X-Api-Key") == "VEILGATE_K3M9XQ2P_DOCS_HEADER_X_API_KEY"


def test_a_scope_is_eight_characters_and_random() -> None:
    scopes = {new_scope() for _ in range(50)}
    assert len(scopes) == 50 and all(re.fullmatch(r"[A-Z2-7]{8}", scope) for scope in scopes)


@pytest.mark.parametrize(("value", "expected"), [("${A}", False), ("Bearer ${A}", False), ("plain", False), ("${A:-x}", True), ("${env:A}", True), ("${}", True), ("a ${A} ${B:-1}", True)])
def test_only_plain_name_references_are_supported(value: str, expected: bool) -> None:
    assert has_unsupported_reference_form(value) is expected


def test_the_keyring_is_tried_first_then_the_environment(in_memory_keyring: MemoryKeyring) -> None:
    store = SecretStore()
    env = {"VEILGATE_MAIL_ENV_KEY": "from-the-environment"}
    assert resolve_value("secret:mail/env/KEY", store, env) == "from-the-environment"
    in_memory_keyring.entries[(SERVICE, "mail/env/KEY")] = "from-the-keyring"
    assert resolve_value("secret:mail/env/KEY", store, env) == "from-the-keyring"


def test_literals_and_embedded_references() -> None:
    store = SecretStore()
    assert resolve_value("literal value", store, {}) == "literal value"
    assert resolve_value("Bearer ${TOKEN} and ${REGION}", store, {"TOKEN": "t", "REGION": "eu"}) == "Bearer t and eu"


def test_an_unresolved_reference_is_an_error_that_names_it_and_holds_no_value() -> None:
    store = SecretStore()
    with pytest.raises(SecretError) as keyring_ref:
        resolve_value("secret:mail/env/MAIL_PASSWORD", store, {})
    assert "mail/env/MAIL_PASSWORD" in str(keyring_ref.value) and "VEILGATE_MAIL_ENV_MAIL_PASSWORD" in str(keyring_ref.value)
    with pytest.raises(SecretError, match=r"environment variables A, B are not set"):
        resolve_value("x ${B} y ${A}", store, {})
    with pytest.raises(SecretError) as several:
        resolve_mapping({"ONE": "secret:a/env/ONE", "TWO": "${NOPE}", "THREE": "fine"}, store, {})
    assert "ONE:" in str(several.value) and "TWO:" in str(several.value) and "THREE" not in str(several.value)


def test_an_unreadable_keyring_falls_back_to_the_environment_and_says_so_when_that_is_missing() -> None:
    keyring.set_keyring(keyring.backends.fail.Keyring())
    store = SecretStore()
    assert store.available() is False and store.get("mail/env/KEY") is None
    assert resolve_value("secret:mail/env/KEY", store, {"VEILGATE_MAIL_ENV_KEY": "from-the-environment"}) == "from-the-environment"
    with pytest.raises(SecretError, match="not in the OS keyring"):
        resolve_value("secret:mail/env/KEY", store, {})
    with pytest.raises(SecretError, match="refused to store"):
        store.set("mail/env/KEY", "v")


def test_the_store_reports_availability_without_touching_anything(in_memory_keyring: MemoryKeyring) -> None:
    assert SecretStore().available() is True
    assert in_memory_keyring.entries == {}


# ── the registry fails closed ─────────────────────────────────────────────────
def stdio_spec(env: dict[str, str]) -> UpstreamSpec:
    return UpstreamSpec(id="mail", command="python", args=["mail.py"], env=env)


def test_the_registry_resolves_references_when_it_builds_the_environment(in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    in_memory_keyring.entries[(SERVICE, "mail/env/MAIL_PASSWORD")] = PASSWORD
    monkeypatch.setenv("MAIL_HOST_FROM_ENV", HOST)
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]))
    env = registry._build_safe_env(stdio_spec({"MAIL_PASSWORD": "secret:mail/env/MAIL_PASSWORD", "MAIL_HOST": "${MAIL_HOST_FROM_ENV}", "LITERAL": "legacy"}))
    assert env["MAIL_PASSWORD"] == PASSWORD and env["MAIL_HOST"] == HOST and env["LITERAL"] == "legacy"


@pytest.mark.anyio
async def test_an_unresolved_secret_means_the_upstream_is_not_started_and_the_error_names_it(caplog: pytest.LogCaptureFixture) -> None:
    spec = stdio_spec({"MAIL_PASSWORD": "secret:mail/env/MAIL_PASSWORD"})
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[spec]))
    with caplog.at_level(logging.DEBUG), pytest.raises(UpstreamUnavailableError) as raised:
        await registry.list_tools_from_upstream(spec)
    message = raised.value.safe_message
    assert "cannot start" in message and "mail/env/MAIL_PASSWORD" in message and "VEILGATE_MAIL_ENV_MAIL_PASSWORD" in message
    assert message.count("Upstream server 'mail'") == 1, "not wrapped a second time"
    assert registry._connections == {}, "no process was started"
    with pytest.raises(UpstreamUnavailableError, match="cannot start"):
        await registry.call_upstream_tool("mail", "send", {})
    assert registry._connections == {}


def test_http_headers_are_resolved_into_the_transport_and_fail_closed(in_memory_keyring: MemoryKeyring) -> None:
    in_memory_keyring.entries[(SERVICE, "docs/header/Authorization")] = f"Bearer {TOKEN}"
    registry = UpstreamRegistry(VeilgatePolicy(upstreams=[]))
    spec = UpstreamSpec(id="docs", transport="http", url=URL, headers={"Authorization": "secret:docs/header/Authorization", "X-Region": "eu"})  # type: ignore[arg-type]
    transport = registry._build_client_target(spec)
    assert transport.headers == {"Authorization": f"Bearer {TOKEN}", "X-Region": "eu"}
    del in_memory_keyring.entries[(SERVICE, "docs/header/Authorization")]
    with pytest.raises(UpstreamUnavailableError) as raised:
        registry._build_client_target(spec)
    assert "cannot connect" in raised.value.safe_message and "headers" in raised.value.safe_message and TOKEN not in raised.value.safe_message


@pytest.mark.anyio
async def test_the_failure_reaches_the_client_through_the_status_tool_without_a_value(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "version: '1'\nextends: recommended\nupstreams:\n  - id: mail\n    command: python\n    args: [mail.py]\n    env:\n      MAIL_PASSWORD: secret:mail/env/MAIL_PASSWORD\n",
        encoding="utf-8",
    )
    loader = PolicyLoader(policy_path=policy_file)
    pipeline, _ = await create_gateway_pipeline(VeilgateSettings(policy_path=policy_file, db_path=tmp_path / "v.db"), policy=loader.load(), policy_loader=loader)
    session = SessionContext(session_id="ses_w7")
    await pipeline.sessions.create_or_touch("ses_w7", "stdio")
    tools = await pipeline.on_list_tools(session)
    assert "veilgate_status" in [t["name"] for t in tools]
    status = pipeline._handle_meta_status()
    text = status.content[0]["text"]
    assert "mail: UPSTREAM_UNAVAILABLE" in text and "mail/env/MAIL_PASSWORD" in text and "VEILGATE_MAIL_ENV_MAIL_PASSWORD" in text


# ── adopt ─────────────────────────────────────────────────────────────────────
class Project:
    def __init__(self, tmp_path: Path, servers: dict[str, object] | None = None) -> None:
        self.dir = tmp_path
        self.client = tmp_path / "mcp.json"
        self.policy = tmp_path / "policy.yaml"
        self.write_client(servers or {"mail": MAIL})

    def write_client(self, servers: dict[str, object]) -> None:
        self.client.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")

    def adopt(self, *extra: str) -> Any:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def scope(self) -> str:
        return str(yaml.safe_load(self.policy.read_text(encoding="utf-8"))["secrets_scope"])

    def upstreams(self) -> dict[str, dict[str, Any]]:
        return {u["source_name"]: u for u in yaml.safe_load(self.policy.read_text(encoding="utf-8"))["upstreams"]}

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.dir.iterdir()}


def assert_no_secret(*texts: str) -> None:
    for text in texts:
        for secret in SECRETS:
            assert secret not in text, f"a secret value appears in: {text[:200]}"


def test_adopt_moves_env_values_into_the_keyring_and_the_policy_holds_references(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path)
    result = project.adopt()
    assert result.exit_code == 0, result.output
    s = project.scope()
    assert project.upstreams()["mail"]["env"] == {"MAIL_HOST": f"secret:{s}/mail/env/MAIL_HOST", "MAIL_PASSWORD": f"secret:{s}/mail/env/MAIL_PASSWORD"}
    assert in_memory_keyring.entries == {(SERVICE, f"{s}/mail/env/MAIL_HOST"): HOST, (SERVICE, f"{s}/mail/env/MAIL_PASSWORD"): PASSWORD}
    assert_no_secret(project.policy.read_text(encoding="utf-8"), result.output)
    assert HOST not in project.policy.read_text(encoding="utf-8"), "every value moves, not only the ones that look secret"
    assert "2 value(s) were moved" in result.output and f"{s}/mail/env/MAIL_PASSWORD" in result.output and SERVICE in result.output


def test_adopt_carries_remote_headers_and_holds_their_values_the_same_way(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path, {"docs": REMOTE})
    result = project.adopt()
    assert result.exit_code == 0, result.output
    spec = project.upstreams()["docs"]
    assert spec["transport"] == "http" and spec["url"] == URL
    s = project.scope()
    assert spec["headers"] == {"Authorization": f"secret:{s}/docs/header/Authorization", "X-Region": f"secret:{s}/docs/header/X-Region"}
    assert in_memory_keyring.entries[(SERVICE, f"{s}/docs/header/Authorization")] == f"Bearer {TOKEN}"
    assert_no_secret(project.policy.read_text(encoding="utf-8"), result.output)
    assert "carries authentication" not in result.output


def test_without_a_keyring_the_policy_references_environment_variables_and_the_report_names_them(tmp_path: Path) -> None:
    keyring.set_keyring(keyring.backends.fail.Keyring())
    project = Project(tmp_path)
    result = project.adopt()
    assert result.exit_code == 0, result.output
    s = project.scope()
    assert project.upstreams()["mail"]["env"]["MAIL_PASSWORD"] == f"${{VEILGATE_{s}_MAIL_ENV_MAIL_PASSWORD}}"
    assert_no_secret(project.policy.read_text(encoding="utf-8"), result.output)
    for needle in ("OS keyring is not used", f"VEILGATE_{s}_MAIL_ENV_MAIL_PASSWORD (for {s}/mail/env/MAIL_PASSWORD)", f"VEILGATE_{s}_MAIL_ENV_MAIL_HOST", "backup", "never printed"):
        assert needle in result.output, needle
    backup = next(project.dir.glob("mcp.veilgate.bak.*.json"))
    assert PASSWORD in backup.read_text(encoding="utf-8"), "the original values stay in the backup, which is where the user gets them"


def test_no_keyring_forces_the_environment_fallback_even_when_a_keyring_exists(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path)
    result = project.adopt("--no-keyring")
    assert result.exit_code == 0 and project.upstreams()["mail"]["env"]["MAIL_PASSWORD"].startswith("${VEILGATE_")
    assert in_memory_keyring.entries == {}


def test_references_the_client_already_wrote_are_kept_not_stored(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    servers = {
        "mail": {"command": "python", "args": ["mail.py"], "env": {"DB_URL": "${DB_URL}"}},
        "docs": {"type": "http", "url": URL, "headers": {"Authorization": "Bearer ${DOCS_TOKEN}"}},
    }
    project = Project(tmp_path, servers)
    result = project.adopt()
    assert result.exit_code == 0, result.output
    assert project.upstreams()["mail"]["env"] == {"DB_URL": "${DB_URL}"}
    assert project.upstreams()["docs"]["headers"] == {"Authorization": "Bearer ${DOCS_TOKEN}"}
    assert in_memory_keyring.entries == {}
    assert "keeps the client's own ${NAME} references" in result.output and "DB_URL" in result.output and "DOCS_TOKEN" in result.output


def test_a_dry_run_stores_nothing_prints_no_value_and_says_what_would_happen(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path, {"mail": MAIL, "docs": REMOTE})
    before = project.files()
    result = project.adopt("--dry-run")
    assert result.exit_code == 0, result.output
    assert in_memory_keyring.entries == {} and project.files() == before
    assert_no_secret(result.output)
    assert "would be moved" in result.output


def test_a_keyring_that_refuses_a_value_changes_nothing_and_removes_what_it_stored(tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path)
    before = project.files()
    real_set = MemoryKeyring.set_password

    def refuse_the_second(self: MemoryKeyring, service: str, username: str, password: str) -> None:
        if len(self.entries) >= 1:
            raise keyring.errors.PasswordSetError("locked")
        real_set(self, service, username, password)

    monkeypatch.setattr(MemoryKeyring, "set_password", refuse_the_second)
    result = project.adopt()
    assert result.exit_code == 1 and "Could not store a secret" in result.output and "Nothing was changed" in result.output
    assert in_memory_keyring.entries == {}, "the value stored before the failure was removed again"
    assert project.files() == before
    assert_no_secret(result.output)


def test_if_the_files_cannot_be_written_the_stored_secrets_are_removed(tmp_path: Path, in_memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    project = Project(tmp_path)

    def broken(*_args: object, **_kwargs: object) -> list[Path]:
        raise OSError("synthetic disk failure")

    monkeypatch.setattr("veilgate.adopt.apply_plan", broken)
    result = project.adopt()
    assert result.exit_code == 1
    assert in_memory_keyring.entries == {}


def test_adopting_the_same_server_again_keeps_it_and_does_not_touch_the_keyring(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path)
    assert project.adopt().exit_code == 0
    stored = dict(in_memory_keyring.entries)
    project.write_client({"mail": MAIL})
    again = project.adopt()
    assert again.exit_code == 0, again.output
    assert "(kept, stdio)" in again.output and list(project.upstreams()) == ["mail"]
    assert in_memory_keyring.entries == stored


def test_a_changed_secret_in_the_client_config_is_a_conflict_not_a_silent_update(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path)
    assert project.adopt().exit_code == 0
    changed = {**MAIL, "env": {**MAIL["env"], "MAIL_PASSWORD": "synthetic-other-password-456"}}
    project.write_client({"mail": changed})
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1 and "already defines differently" in result.output
    assert project.files() == before
    assert in_memory_keyring.entries[(SERVICE, f"{project.scope()}/mail/env/MAIL_PASSWORD")] == PASSWORD
    assert "synthetic-other-password" not in result.output


def test_a_missing_keyring_entry_is_stored_again_on_a_repeat_adopt(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path)
    assert project.adopt().exit_code == 0
    in_memory_keyring.entries.clear()
    project.write_client({"mail": MAIL})
    assert project.adopt().exit_code == 0
    assert in_memory_keyring.entries[(SERVICE, f"{project.scope()}/mail/env/MAIL_PASSWORD")] == PASSWORD


def test_an_older_policy_with_plaintext_values_keeps_working_and_is_not_rewritten(tmp_path: Path) -> None:
    project = Project(tmp_path, {"notes": {"command": "python", "args": ["notes.py"]}})
    legacy = f"# mine\nversion: '1'\nextends: recommended\nupstreams:\n  - id: old\n    command: python\n    args: [old.py]\n    env:\n      OLD_KEY: {PASSWORD}\n"
    project.policy.write_text(legacy, encoding="utf-8")
    assert project.adopt().exit_code == 0
    text = project.policy.read_text(encoding="utf-8")
    assert all(line in text.split("\n") for line in legacy.split("\n") if line), "the existing upstream, plaintext value and comment are untouched"
    assert resolve_value(PASSWORD, SecretStore(), {}) == PASSWORD, "a literal still resolves to itself"


def test_validate_warns_about_references_that_do_not_resolve_here_and_never_prints_a_value(tmp_path: Path, in_memory_keyring: MemoryKeyring) -> None:
    project = Project(tmp_path)
    assert project.adopt().exit_code == 0
    in_memory_keyring.entries.clear()
    result = runner.invoke(app, ["validate", "--config", str(project.policy)])
    assert result.exit_code == 0, result.output
    s = project.scope()
    assert "WARNING mail: its env cannot be resolved here" in result.output and f"{s}/mail/env/MAIL_PASSWORD" in result.output
    assert_no_secret(result.output)
    in_memory_keyring.entries[(SERVICE, f"{s}/mail/env/MAIL_HOST")] = HOST
    in_memory_keyring.entries[(SERVICE, f"{s}/mail/env/MAIL_PASSWORD")] = PASSWORD
    assert "WARNING" not in runner.invoke(app, ["validate", "--config", str(project.policy)]).output


def test_nothing_the_user_reads_after_adopt_contains_a_value(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    project = Project(tmp_path, {"mail": MAIL, "docs": REMOTE})
    with caplog.at_level(logging.DEBUG):
        adopt = project.adopt()
        dry = project.adopt("--dry-run")
        validate = runner.invoke(app, ["validate", "--config", str(project.policy)])
        restore = project.adopt("--restore")
    assert adopt.exit_code == 0 and restore.exit_code == 0
    assert_no_secret(adopt.output, dry.output, validate.output, restore.output, caplog.text, project.policy.read_text(encoding="utf-8"))
