"""W3: remote servers are migrated when the policy can hold them completely; anything else is refused before a byte is written,
unless the user leaves that server direct on purpose (and then it is recorded and reported, never silent).

Synthetic configs and values only, in tmp_path.
"""

import json
from pathlib import Path

import pytest
import yaml
from _helpers.synthetic_secrets import GITHUB_TOKEN
from typer.testing import CliRunner

from veilgate.adopt import list_backups, redact_secrets
from veilgate.cli import app
from veilgate.config.client_entries import (
    declared_transport,
    looks_like_secret,
    unsupported_reason,
    upstream_fields,
)
from veilgate.config.policy_loader import PolicyLoader, load_mcp_json
from veilgate.exceptions import ConfigError

runner = CliRunner()

TOKEN = "synthetic-bearer-token-not-real"
URL = "https://remote.example.invalid/mcp"
NOTES = {"command": "python", "args": ["notes.py"]}
HTTP = {"type": "http", "url": URL}
SSE = {"type": "sse", "url": "https://remote.example.invalid/sse"}
WITH_HEADERS = {"type": "http", "url": URL, "headers": {"Authorization": f"Bearer {TOKEN}"}}  # carried since W7: the value goes to the keyring
WITH_OAUTH = {"type": "http", "url": URL, "oauth": {"clientId": "synthetic"}}  # still unsupported: refuses the run


# ── which entries are supported ───────────────────────────────────────────────
@pytest.mark.parametrize(
    "entry",
    [
        NOTES,
        {"type": "stdio", **NOTES, "env": {"A": "b"}},
        HTTP,
        SSE,
        {"type": "streamable-http", "url": URL},
        {"type": "http", "url": "https://remote.example.invalid/api?page=2&limit=10"},
        {"type": "http", "url": "https://remote.example.invalid/v1/some-long-descriptive-resource-name/mcp"},
        WITH_HEADERS,
        {"type": "http", "url": URL, "headers": {}},
        {"type": "sse", "url": URL, "headers": {"X-Api-Key": "${REMOTE_KEY}", "Authorization": "Bearer ${REMOTE_TOKEN}"}},
        {"command": "python", "env": {"DB_URL": "${DB_URL}"}},
    ],
)
def test_supported_entries(entry: dict[str, object]) -> None:
    assert unsupported_reason(entry) is None


UNSUPPORTED = [
    ({"type": "http", "url": URL, "headers": ["not", "a", "mapping"]}, "headers that are not a mapping of strings"),
    ({"type": "http", "url": URL, "headers": {"X-Retries": 3}}, "headers that are not a mapping of strings"),
    ({"type": "http", "url": URL, "headers": {"Authorization": "Bearer ${TOKEN:-fallback}"}}, "form other than ${NAME} in its headers"),
    ({"type": "http", "url": URL, "headers": {"Authorization": "Bearer ${env:TOKEN}"}}, "form other than ${NAME} in its headers"),
    ({"type": "http", "url": URL, "headersHelper": "get-token.sh"}, "authentication"),
    ({"type": "http", "url": URL, "oauth": {"clientId": "synthetic"}}, "authentication"),
    ({"type": "http", "url": URL, "apiKey": TOKEN}, "authentication"),
    ({"url": URL, "authorization_token": TOKEN}, "authentication"),
    ({}, "neither a command nor a url"),
    ({"type": "http"}, "neither a command nor a url"),
    ({"command": "python", "url": URL}, "both a command and a url"),
    ({"type": "websocket", "url": "wss://remote.example.invalid"}, "transport type 'websocket', which is not supported"),
    ({"type": "stdio", "url": URL}, "type stdio but a url"),
    ({"type": "http", "command": "python"}, "type http but a command"),
    ({**NOTES, "cwd": "/somewhere"}, "settings that are not carried over (cwd)"),
    ({**NOTES, "disabled": True}, "settings that are not carried over (disabled)"),
    ({**HTTP, "args": ["x"]}, "settings that are not carried over (args)"),
    ({"url": f"https://user:{TOKEN}@remote.example.invalid/mcp"}, "credentials in its url"),
    ({"url": f"{URL}?token={TOKEN}"}, "credentials in its url query (token)"),
    ({"url": f"{URL}?api_key={TOKEN}&x=1"}, "credentials in its url query (api_key)"),
    ({"url": f"{URL}?sig={TOKEN}"}, "credentials in its url query (sig)"),
    ({"type": "http", "url": f"{URL}?pwd=hunter2"}, "credentials in its url query (pwd)"),
    ({"type": "http", "url": f"{URL}?k={TOKEN}"}, "credentials in its url query (k)"),
    ({"type": "http", "url": f"{URL}?x={GITHUB_TOKEN}"}, "credentials in its url query (x)"),
    ({"type": "http", "url": f"{URL}?id=abcdef0123456789ABCDEF99"}, "credentials in its url query (id)"),
    ({"type": "http", "url": f"{URL}#access_token={TOKEN}"}, "fragment in its url"),
    ({"type": "http", "url": f"https://remote.example.invalid/mcp/{TOKEN}9"}, "path segment that looks like a credential"),
    ({"type": "http", "url": "https://remote.example.invalid/mcp/sk-live-abc"}, "path segment that looks like a credential"),
    ({"type": "http", "url": "https://${REMOTE_HOST}/mcp"}, "environment-variable expansion"),
    ({"type": "http", "url": "ftp://remote.example.invalid/mcp"}, "not a plain http(s) url"),
    ({"type": "http", "url": "https://"}, "not a plain http(s) url"),
    ({"type": "http", "url": ""}, "empty url"),
    ({"url": URL}, "has a url but no \"type\": the transport is not guessed"),
    ({"url": "https://remote.example.invalid/sse"}, "has a url but no \"type\": the transport is not guessed"),
    ({"type": "HTTP", "url": URL}, "transport type 'HTTP', which is not supported"),
    ({"type": "streamable_http", "url": URL}, "transport type 'streamable_http', which is not supported"),
    ({"type": "ws", "url": "wss://remote.example.invalid/mcp"}, "transport type 'ws', which is not supported"),
    ({"type": "sdk", "name": "x"}, "neither a command nor a url"),
    ({"type": ["http"], "url": URL}, "which is not supported"),
    ({"command": "python", "env": {"DB_URL": "${DB_URL:-sqlite://x}"}}, "form other than ${NAME} in its env"),
    ({"command": "python", "env": {"DIR": "${env:HOME}/x"}}, "form other than ${NAME} in its env"),
    ({"command": "python", "envFile": ".env"}, "settings that are not carried over (envFile)"),
    ({"type": "http", "url": URL, "auth": {"CLIENT_ID": "x"}}, "authentication or credentials (auth)"),
    ({"type": "http", "url": URL, "timeout": 5000}, "settings that are not carried over (timeout)"),
    ({"command": ""}, "empty command"),
    ({"command": "python", "args": "server.py"}, "args that are not a list of strings"),
    ({"command": "python", "args": [1]}, "args that are not a list of strings"),
    ({"command": "python", "env": {"PORT": 8080}}, "env that is not a mapping of strings"),
    ({"command": "python", "args": ["--key", "${API_KEY}"]}, "variable expansion"),
    ("just a string", "is not an object"),
]


@pytest.mark.parametrize(("entry", "fragment"), UNSUPPORTED)
def test_unsupported_entries_say_why_without_printing_values(entry: object, fragment: str) -> None:
    reason = unsupported_reason(entry)
    assert reason is not None and fragment in reason
    assert TOKEN not in reason and "get-token.sh" not in reason


def test_the_transport_of_a_url_entry_is_declared_or_chosen_never_guessed() -> None:
    assert declared_transport(HTTP) == "http" and declared_transport(SSE) == "sse"
    assert declared_transport({"type": "streamable-http", "url": URL}) == "http"
    assert declared_transport({"url": URL}) is None
    assert declared_transport({"url": "https://remote.example.invalid/sse"}) is None, "a /sse path is not a declaration"
    assert unsupported_reason({"url": URL}, "http") is None and unsupported_reason({"url": URL}, "sse") is None
    assert upstream_fields({"url": URL}, "sse") == {"transport": "sse", "url": URL}
    assert upstream_fields({"url": "https://remote.example.invalid/sse"}, "http")["transport"] == "http"
    assert "but --transport says sse" in (unsupported_reason(HTTP, "sse") or "")
    assert unsupported_reason(HTTP, "http") is None
    assert "command (stdio) server" in (unsupported_reason(NOTES, "http") or "")


def test_credential_shaped_strings() -> None:
    for secret in [GITHUB_TOKEN, "sk-live-abc", "eyJhbGciOi", "abcdefghij0123456789ABCD", "Bearer"]:
        assert looks_like_secret(secret), secret
    for plain in ["mcp", "v1", "some-long-descriptive-resource-name", "workspace", "12345", "a-b-c-d-e-f-g-h-i-j-k-l"]:
        assert not looks_like_secret(plain), plain


# ── adopt ─────────────────────────────────────────────────────────────────────
class Project:
    def __init__(self, tmp_path: Path, policy_text: str | None = None) -> None:
        self.dir = tmp_path
        self.client = tmp_path / ".mcp.json"
        self.policy = tmp_path / "policy.yaml"
        if policy_text is not None:
            self.policy.write_bytes(policy_text.encode("utf-8"))

    def write_client(self, servers: dict[str, object]) -> None:
        self.client.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")

    def adopt(self, *extra: str) -> object:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def servers(self) -> dict[str, object]:
        return json.loads(self.client.read_text(encoding="utf-8"))["mcpServers"]

    def policy_data(self) -> dict[str, object]:
        return yaml.safe_load(self.policy.read_text(encoding="utf-8"))

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in self.dir.iterdir()}


def test_supported_remote_servers_are_adopted_with_their_url_and_transport(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "docs": HTTP, "events": SSE, "plain": {"url": "https://plain.example.invalid/mcp"}})
    result = project.adopt("--transport", "plain=http")
    assert result.exit_code == 0, result.output
    upstreams = {u["source_name"]: u for u in project.policy_data()["upstreams"]}
    assert (upstreams["docs"]["transport"], upstreams["docs"]["url"]) == ("http", URL)
    assert (upstreams["events"]["transport"], upstreams["events"]["url"]) == ("sse", "https://remote.example.invalid/sse")
    assert (upstreams["plain"]["transport"], upstreams["plain"]["url"]) == ("http", "https://plain.example.invalid/mcp")
    assert "command" not in upstreams["docs"] and "args" not in upstreams["docs"]
    assert upstreams["notes"]["transport"] == "stdio"
    assert "docs -> docs -> tools exposed as docs_<tool> (added, http)" in result.output
    assert "plain -> plain -> tools exposed as plain_<tool> (added, http)" in result.output
    assert list(project.servers()) == ["veilgate"]
    assert runner.invoke(app, ["validate", "--config", str(project.policy)]).exit_code == 0
    assert "UNPROTECTED" not in result.output


def test_a_url_entry_without_a_type_is_refused_not_guessed_and_a_sse_path_changes_nothing(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "a": {"url": URL}, "b": {"url": "https://remote.example.invalid/sse"}})
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1
    assert "'a' has a url but no" in result.output and "'b' has a url but no" in result.output
    assert "--transport NAME=http|sse" in result.output
    assert project.files() == before


def test_the_transport_flag_is_the_explicit_choice_and_is_checked(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "a": {"url": URL}, "b": {"url": "https://remote.example.invalid/sse"}, "c": HTTP})
    ok = project.adopt("--transport", "a=http", "--transport", "b=sse")
    assert ok.exit_code == 0, ok.output
    upstreams = {u["source_name"]: u["transport"] for u in project.policy_data()["upstreams"]}
    assert upstreams == {"notes": "stdio", "a": "http", "b": "sse", "c": "http"}
    assert "b -> bx -> tools exposed as bx_<tool> (added, sse)" in ok.output


@pytest.mark.parametrize(
    ("args", "fragment"),
    [
        (["--transport", "a=ws"], "takes http or sse"),
        (["--transport", "a"], "NAME=http or NAME=sse"),
        (["--transport", "missing=http"], "names no server"),
        (["--transport", "c=sse"], "has type http but --transport says sse"),
        (["--transport", "notes=http"], "command (stdio) server"),
    ],
)
def test_a_wrong_transport_flag_is_refused_and_writes_nothing(tmp_path: Path, args: list[str], fragment: str) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "a": {"url": URL}, "c": HTTP})
    before = project.files()
    result = project.adopt(*args)
    assert result.exit_code == 1 and fragment in result.output
    assert project.files() == before


def test_a_refused_run_writes_nothing_and_names_every_problem(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": WITH_OAUTH, "odd": {}, "cwdsrv": {**NOTES, "cwd": "/x"}})
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1
    assert project.files() == before, "no policy, no backup, no lock file, client untouched"
    for fragment in ("'remote' carries authentication", "'odd' has neither", "'cwdsrv' has settings", "--leave-direct"):
        assert fragment in result.output
    assert TOKEN not in result.output


def test_a_dry_run_prints_the_same_name_to_id_report_and_writes_nothing(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "docs": HTTP, "remote": WITH_HEADERS})
    before = project.files()
    result = project.adopt("--dry-run", "--leave-direct", "remote")
    assert result.exit_code == 0, result.output
    assert "notes -> notes -> tools exposed as notes_<tool> (added, stdio)" in result.output
    assert "docs -> docs -> tools exposed as docs_<tool> (added, http)" in result.output
    assert "UNPROTECTED: remote is reachable without Veilgate" in result.output
    assert "DRY RUN | would add 2" in result.output
    assert project.files() == before


def test_a_dry_run_refuses_the_same_way(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"remote": WITH_OAUTH})
    before = project.files()
    result = project.adopt("--dry-run")
    assert result.exit_code == 1
    assert "'remote' carries authentication" in result.output
    assert project.files() == before


def test_a_collision_is_reported_together_with_unsupported_servers(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES})
    assert project.adopt().exit_code == 0
    project.write_client({"notes": {"command": "python", "args": ["other.py"]}, "remote": WITH_OAUTH})
    before = project.files()
    result = project.adopt()
    assert result.exit_code == 1
    assert "'notes' becomes 'notes'" in result.output and "'remote' carries authentication" in result.output
    assert project.files() == before


def test_a_changed_url_for_an_adopted_server_is_a_conflict_not_a_silent_update(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"docs": HTTP})
    assert project.adopt().exit_code == 0
    project.write_client({"docs": {"type": "http", "url": "https://elsewhere.example.invalid/mcp"}})
    before = project.files()
    assert project.adopt().exit_code == 1
    assert project.files() == before
    project.write_client({"docs": HTTP})
    again = project.adopt()
    assert again.exit_code == 0 and "(kept, http)" in again.output
    assert [u["id"] for u in project.policy_data()["upstreams"]] == ["docs"]


CREDENTIAL_URLS = {
    "user_info": f"https://user:{TOKEN}@remote.example.invalid/mcp",
    "query_token": f"{URL}?token={TOKEN}",
    "query_unusual_name": f"{URL}?k={TOKEN}",
    "query_innocent_name": f"{URL}?workspace={GITHUB_TOKEN}",
    "fragment": f"{URL}#access_token={TOKEN}",
    "path_segment": f"https://remote.example.invalid/mcp/{GITHUB_TOKEN}",
}


@pytest.mark.parametrize("kind", CREDENTIAL_URLS)
def test_credential_bearing_urls_are_not_migrated_and_never_printed(tmp_path: Path, kind: str) -> None:
    url = CREDENTIAL_URLS[kind]
    secret = url
    secrets = [TOKEN, GITHUB_TOKEN]
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "docs": {"type": "http", "url": url}})
    before = project.files()

    for extra in ([], ["--dry-run"]):
        refused = project.adopt(*extra)
        assert refused.exit_code == 1, (kind, refused.output)
        assert "'docs' has" in refused.output and "credential" in refused.output
        assert not any(s in refused.output for s in secrets) and secret not in refused.output, "neither the secret nor the whole url is printed"
        assert project.files() == before, "nothing was migrated or written"

    for extra in (["--dry-run", "--leave-direct", "docs"], ["--leave-direct", "docs"]):
        allowed = project.adopt(*extra)
        assert allowed.exit_code == 0, allowed.output
        assert not any(s in allowed.output for s in secrets), "the secret is not printed on a left-direct run"
        assert "UNPROTECTED: docs is reachable without Veilgate" in allowed.output
    assert not any(s in project.policy.read_text(encoding="utf-8") for s in secrets), "the secret is not in the policy"
    assert project.servers()["docs"]["url"] == url, "the left-direct entry is untouched in the client config"
    validate = runner.invoke(app, ["validate", "--config", str(project.policy)])
    again = project.adopt()
    restore = project.adopt("--restore")
    assert not any(s in out for s in secrets for out in (validate.output, again.output, restore.output))


def test_a_url_with_a_secret_is_never_written_to_the_policy(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"docs": {"url": f"{URL}?token={TOKEN}"}})
    assert project.adopt().exit_code == 1
    assert not project.policy.exists()


# ── leaving a server direct, on purpose ───────────────────────────────────────
def test_leave_direct_keeps_the_entry_records_it_and_says_so(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": WITH_HEADERS})
    original = project.client.read_bytes()
    result = project.adopt("--leave-direct", "remote")
    assert result.exit_code == 0, result.output
    assert "UNPROTECTED: remote is reachable without Veilgate" in result.output
    assert list(project.servers()) == ["veilgate", "remote"]
    assert project.servers()["remote"] == WITH_HEADERS, "the entry, headers included, is untouched in the client config"
    policy_text = project.policy.read_text(encoding="utf-8")
    assert TOKEN not in policy_text, "the secret never reaches the policy"
    assert project.policy_data()["unprotected_servers"] == ["remote"]
    assert [u["source_name"] for u in project.policy_data()["upstreams"]] == ["notes"]
    assert TOKEN not in result.output
    assert [b.read_bytes() for b in list_backups(project.client)] == [original]


def test_the_acknowledgement_persists_and_is_reported_on_every_run(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": WITH_HEADERS})
    assert project.adopt("--leave-direct", "remote").exit_code == 0
    project.write_client({**project.servers(), "mail": {"command": "python", "args": ["mail.py"]}})
    result = project.adopt()
    assert result.exit_code == 0, result.output
    assert "UNPROTECTED: remote is reachable without Veilgate" in result.output
    assert list(project.servers()) == ["veilgate", "remote"]
    assert project.policy_data()["unprotected_servers"] == ["remote"], "recorded once"
    assert [u["source_name"] for u in project.policy_data()["upstreams"]] == ["notes", "mail"]
    dry = project.adopt("--dry-run")
    assert "UNPROTECTED: remote" in dry.output
    assert TOKEN not in dry.output


def test_a_config_with_only_direct_servers_records_them_and_leaves_the_client_alone(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"remote": WITH_HEADERS})
    before = project.client.read_bytes()
    result = project.adopt("--leave-direct", "remote")
    assert result.exit_code == 0, result.output
    assert project.client.read_bytes() == before and not list_backups(project.client)
    assert project.policy_data()["unprotected_servers"] == ["remote"]
    again = project.adopt()
    assert "Nothing to adopt" in again.output and "UNPROTECTED: remote" in again.output
    assert not list(tmp_path.glob("*.lock"))


def test_leave_direct_with_an_unknown_name_is_refused_so_a_typo_cannot_hide_a_bypass(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": WITH_HEADERS})
    before = project.files()
    result = project.adopt("--leave-direct", "remtoe")
    assert result.exit_code == 1 and "remtoe" in result.output
    assert project.files() == before


def test_leave_direct_works_for_each_kind_of_unsupported_entry_and_is_repeatable(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": WITH_HEADERS, "odd": {"command": "python", "cwd": "/x"}})
    assert project.adopt("--leave-direct", "remote", "--leave-direct", "odd").exit_code == 0
    assert project.policy_data()["unprotected_servers"] == ["remote", "odd"]
    assert list(project.servers()) == ["veilgate", "remote", "odd"]


def test_restore_after_leave_direct_returns_the_original(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": WITH_HEADERS})
    original = project.client.read_bytes()
    assert project.adopt("--leave-direct", "remote").exit_code == 0
    assert project.adopt("--restore").exit_code == 0
    assert project.client.read_bytes() == original


def test_dry_run_masks_secret_looking_parts_of_urls_it_has_to_show(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"notes": NOTES, "remote": {"url": f"https://user:{TOKEN}@remote.example.invalid/mcp?token={TOKEN}&x=1"}})
    result = project.adopt("--dry-run", "--leave-direct", "remote")
    assert result.exit_code == 0, result.output
    assert TOKEN not in result.output
    masked = redact_secrets({"mcpServers": {"remote": {"url": f"https://user:{TOKEN}@remote.example.invalid/mcp/{TOKEN}9?token={TOKEN}&x=1#frag"}}})
    assert masked == {"mcpServers": {"remote": {"url": "https://***@remote.example.invalid/mcp/***?token=***&x=***#***"}}}


COMMENTED = """# my policy
version: '1'   # schema
extends: strict

# keep this
protect: [ssn]   # important
"""


def test_the_policy_edit_for_remote_servers_and_acknowledgements_keeps_comments(tmp_path: Path) -> None:
    project = Project(tmp_path, COMMENTED)
    project.write_client({"docs": HTTP, "remote": WITH_HEADERS})
    assert project.adopt("--leave-direct", "remote").exit_code == 0
    text = project.policy.read_text(encoding="utf-8")
    for line in COMMENTED.split("\n"):
        assert line in text
    data = project.policy_data()
    assert data["unprotected_servers"] == ["remote"] and [u["source_name"] for u in data["upstreams"]] == ["docs"]


# ── the in-memory path shares the rules ───────────────────────────────────────
def test_load_mcp_json_builds_remote_upstreams_and_refuses_unsupported_entries(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"mcpServers": {"notes": NOTES, "docs": HTTP, "events": SSE}}), encoding="utf-8")
    specs = {s.source_name: s for s in load_mcp_json(good)}
    assert (specs["docs"].transport.value, specs["docs"].url) == ("http", URL)
    assert specs["events"].transport.value == "sse"
    assert specs["notes"].command == "python"
    assert PolicyLoader(from_mcp_json=good).load().upstreams[1].url == URL

    ambiguous = tmp_path / "ambiguous.json"
    ambiguous.write_text(json.dumps({"mcpServers": {"docs": {"url": URL}}}), encoding="utf-8")
    with pytest.raises(ConfigError, match="has a url but no"):
        load_mcp_json(ambiguous)

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"mcpServers": {"notes": NOTES, "remote": WITH_OAUTH}}), encoding="utf-8")
    with pytest.raises(ConfigError, match="'remote' carries authentication") as raised:
        load_mcp_json(bad)
    assert TOKEN not in str(raised.value)
