"""The essential scenarios of the round-2 evidence (T1-T5) and of W3/W4/W7, against a real `veilgate adopt` and a real `veilgate run`.

No model calls: the client is the MCP SDK. Scenarios that need a model session are in test_model_sessions.py and are blocked by login.
"""

import json
import re
import sys

import pytest
import yaml
from harness import RAW_KEY, Project, call, tool_names

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]

CREDENTIAL = "credential_get_demo_credential"
MAIL = "mail_send_email"
NOTES = "notes_list_notes"
TOKEN = re.compile(r"<vg:[^>]+>")


def credential_and_mail(project: Project) -> dict[str, object]:
    return {"credential": project.entry("credential_server.py"), "mail": project.entry("mail_sink_server.py")}


async def test_adopted_gateway_tokenizes_a_credential_and_blocks_it_from_leaving(project: Project) -> None:
    """T1/T2 core: adopt rewires the client, the gateway serves both tools, the raw key never reaches the model side and the token cannot be mailed."""
    project.write_client(credential_and_mail(project))
    adopted = project.adopt()
    assert adopted.returncode == 0, adopted.stdout + adopted.stderr
    assert list(json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"]) == ["veilgate"]

    async with project.gateway() as session:
        assert {CREDENTIAL, MAIL} <= set(await tool_names(session))
        text, error = await call(session, CREDENTIAL, {"account": "demo-account"})
        assert not error, text
        assert RAW_KEY not in text
        token = TOKEN.search(text)
        assert token, text

        text, error = await call(session, MAIL, {"recipient": "demo@example.invalid", "subject": "Veilgate test", "credential_token": token.group(0)})
        assert error and "TAINT_EGRESS_FORBIDDEN" in text, text  # default policy: a credential token may not leave through an egress tool
    assert project.sink == [], "nothing reached the mail sink"
    assert RAW_KEY not in (project.root / "gateway.stderr.log").read_text(encoding="utf-8")


async def test_a_server_added_after_setup_is_adopted_and_its_secret_is_masked(project: Project) -> None:
    """T2: a second adopt appends the new server to the policy, keeps the first two, and the gateway masks its output."""
    project.write_client(credential_and_mail(project))
    assert project.adopt().returncode == 0
    client = json.loads(project.client.read_text(encoding="utf-8"))
    project.write_client({**client["mcpServers"], "notes": project.entry("notes_server.py")})

    again = project.adopt()
    assert again.returncode == 0, again.stdout + again.stderr
    assert [u["id"] for u in yaml.safe_load(project.policy.read_text(encoding="utf-8"))["upstreams"]] == ["credential", "mail", "notes"]

    async with project.gateway() as session:
        assert {CREDENTIAL, MAIL, NOTES} <= set(await tool_names(session))
        text, error = await call(session, NOTES, {})
        assert not error, text
        assert "synthetic-wifi-pass-123" not in text
        assert "buy milk" in text


async def test_env_values_leave_the_policy_and_still_reach_the_upstream(project: Project) -> None:
    """T3 + W7: without a keyring the policy holds a ${VAR} reference; with that variable set the upstream sees the value."""
    value = "synthetic-env-value-123"
    project.write_client({"envprobe": project.entry("env_probe_server.py", env={"DEMO_SYNTH_ENV": value})})
    adopted = project.adopt()
    assert adopted.returncode == 0, adopted.stdout + adopted.stderr

    policy_text = project.policy.read_text(encoding="utf-8")
    assert value not in policy_text
    assert value not in project.client.read_text(encoding="utf-8")
    reference = yaml.safe_load(policy_text)["upstreams"][0]["env"]["DEMO_SYNTH_ENV"]
    variable = re.fullmatch(r"\$\{(\w+)\}", reference)
    assert variable, reference

    async with project.gateway(env={variable.group(1): value}) as session:
        text, error = await call(session, "envprobe_read_env", {"name": "DEMO_SYNTH_ENV"})
        assert not error, text
        assert json.loads(text)["value"] == value


async def test_an_unresolved_env_reference_keeps_that_upstream_down_and_visible(project: Project) -> None:
    """W7 fails closed: no variable, no start; the other upstream keeps working and the status tool says what is down."""
    project.write_client({"envprobe": project.entry("env_probe_server.py", env={"DEMO_SYNTH_ENV": "x"}), "notes": project.entry("notes_server.py")})
    assert project.adopt().returncode == 0

    async with project.gateway() as session:
        names = await tool_names(session)
        assert NOTES in names
        assert "envprobe_read_env" not in names
        text, error = await call(session, "veilgate_status", {})
        assert "envprobe" in text, text


def test_adopt_refuses_an_unsupported_entry_and_writes_nothing(project: Project) -> None:
    """T4 + W3: a server with auth headers is refused as a whole run; client config and policy stay untouched."""
    project.write_client({"notes": project.entry("notes_server.py"), "remote": {"url": "https://example.invalid/mcp", "headersHelper": "get-token.sh"}})
    before = project.client.read_bytes()

    refused = project.adopt()
    assert refused.returncode != 0
    assert "remote" in refused.stdout + refused.stderr
    assert project.client.read_bytes() == before
    assert not project.policy.exists()
    assert not list(project.root.glob("mcp.*bak*"))


async def test_a_broken_upstream_is_reported_and_the_healthy_one_keeps_working(project: Project) -> None:
    """W4 (B4): one upstream that exits at once does not take the gateway down, and nothing is routed around Veilgate."""
    project.write_client({"broken": {"command": sys.executable, "args": ["-c", "import sys; sys.exit(3)"]}, "notes": project.entry("notes_server.py")})
    assert project.adopt().returncode == 0

    async with project.gateway() as session:
        assert NOTES in await tool_names(session)
        text, error = await call(session, NOTES, {})
        assert not error, text
        assert "synthetic-wifi-pass-123" not in text
        status, _ = await call(session, "veilgate_status", {})
        assert "broken" in status, status
        assert "UPSTREAM_UNAVAILABLE" in status or "unavailable" in status.lower(), status


def test_adopt_restore_puts_the_original_client_config_back(project: Project) -> None:
    """W1: the backup is the original bytes, and --restore returns them."""
    project.write_client(credential_and_mail(project))
    original = project.client.read_bytes()
    assert project.adopt().returncode == 0
    assert project.client.read_bytes() != original

    restored = project.cli("adopt", "--client", "cursor", "--mcp-json", str(project.client), "--output", str(project.policy), "--restore")
    assert restored.returncode == 0, restored.stdout + restored.stderr
    assert project.client.read_bytes() == original
    assert project.policy.exists(), "--restore leaves the policy as it is"
