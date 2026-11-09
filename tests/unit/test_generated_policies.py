"""W5: newly generated policies (`adopt` and `policy init`) carry no invented protect/drop terms, existing policies are left alone, and the
recommended protections still apply (the synthetic API key stays masked). Synthetic data only.
"""

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner
from ulid import ULID

from veilgate.adopt import STARTER_POLICY
from veilgate.cli import app
from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline
from veilgate.services.models import SessionContext, ToolRef

runner = CliRunner()

OLD_PLACEHOLDERS = ["margin", "salary", "ssn", "debug_trace", "internal_id", "deal_margin", "salary_band", "diagnosis", "internal_row_id", "audit_metadata"]
API_KEY = "synthetic_api_key_7F3A9C21_NOT_REAL"
PASSWORD = "synthetic-pass-123"
SECRET = "synthetic-secret-789"
SSN = "123-45-6789"
PAYLOAD = {"customer": "Alice", "api_key": API_KEY, "password": PASSWORD, "ssn": SSN, "secret": SECRET, "margin": 0.42, "salary": "145000"}


def generate_with_adopt(tmp_path: Path) -> Path:
    client = tmp_path / "mcp.json"
    client.write_text(json.dumps({"mcpServers": {"notes": {"command": "python", "args": ["notes.py"]}}}), encoding="utf-8")
    policy = tmp_path / "adopted.yaml"
    result = runner.invoke(app, ["adopt", "--mcp-json", str(client), "-o", str(policy)])
    assert result.exit_code == 0, result.output
    return policy


def generate_with_init(tmp_path: Path, profile: str = "recommended") -> Path:
    policy = tmp_path / f"init_{profile}.yaml"
    result = runner.invoke(app, ["policy", "init", "-o", str(policy), "--profile", profile])
    assert result.exit_code == 0, result.output
    return policy


async def minimize(tmp_path: Path, policy_file: Path, payload: dict[str, object]) -> dict[str, object]:
    loader = PolicyLoader(policy_path=policy_file)
    pipeline, _ = await create_gateway_pipeline(
        VeilgateSettings(policy_path=policy_file, db_path=tmp_path / f"{policy_file.stem}.db"), policy=loader.load(), policy_loader=loader
    )
    session = SessionContext(session_id="ses_w5")
    await pipeline.sessions.create_or_touch(session.session_id, "stdio")
    result = await pipeline.minimizer.minimize(dict(payload), ToolRef(server="srv", tool="tool"), session, str(ULID()))
    return result.structured_content or {}


def is_token(value: object) -> bool:
    return isinstance(value, str) and value.startswith("<vg:")


# ── no invented terms ─────────────────────────────────────────────────────────
def test_adopt_generates_the_recommended_profile_and_the_upstreams_only(tmp_path: Path) -> None:
    policy = generate_with_adopt(tmp_path)
    data = yaml.safe_load(policy.read_text(encoding="utf-8"))
    assert STARTER_POLICY == {"version": "1", "extends": "recommended"}
    assert data["extends"] == "recommended"
    assert [u["source_name"] for u in data["upstreams"]] == ["notes"]
    assert "protect" not in data and "drop" not in data
    text = policy.read_text(encoding="utf-8")
    assert not [term for term in OLD_PLACEHOLDERS if term in text]


@pytest.mark.parametrize("profile", ["recommended", "strict"])
def test_policy_init_has_no_invented_terms_beyond_secret(tmp_path: Path, profile: str) -> None:
    policy = generate_with_init(tmp_path, profile)
    data = yaml.safe_load(policy.read_text(encoding="utf-8"))
    assert data == {"version": "1", "extends": profile, "default_tool_allow": True, "upstreams": [], "protect": ["secret"]}
    assert "drop" not in data
    text = policy.read_text(encoding="utf-8")
    assert not [term for term in OLD_PLACEHOLDERS if term in text]
    assert runner.invoke(app, ["validate", "--config", str(policy)]).exit_code == 0


# ── existing files are left alone ─────────────────────────────────────────────
USER_POLICY = """# my policy
version: '1'
extends: strict
protect:
  - deal_margin   # mine, on purpose
  - salary_band
drop: [internal_row_id, audit_metadata]   # mine too
"""


def test_adopt_keeps_the_protect_and_drop_lists_of_an_existing_policy(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text(USER_POLICY, encoding="utf-8")
    client = tmp_path / "mcp.json"
    client.write_text(json.dumps({"mcpServers": {"notes": {"command": "python", "args": ["notes.py"]}}}), encoding="utf-8")
    result = runner.invoke(app, ["adopt", "--mcp-json", str(client), "-o", str(policy)])
    assert result.exit_code == 0, result.output
    text = policy.read_text(encoding="utf-8")
    assert all(line in text.split("\n") for line in USER_POLICY.split("\n") if line), "every original line, comments included, is still there"
    data = yaml.safe_load(text)
    assert data["protect"] == ["deal_margin", "salary_band"] and data["drop"] == ["internal_row_id", "audit_metadata"] and data["extends"] == "strict"


def test_policy_init_never_overwrites_an_existing_file_without_force(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text(USER_POLICY, encoding="utf-8")
    result = runner.invoke(app, ["policy", "init", "-o", str(policy)])
    assert result.exit_code == 1 and "already exists" in result.output and "--force" in result.output
    assert policy.read_text(encoding="utf-8") == USER_POLICY
    forced = runner.invoke(app, ["policy", "init", "-o", str(policy), "--force"])
    assert forced.exit_code == 0
    assert yaml.safe_load(policy.read_text(encoding="utf-8"))["protect"] == ["secret"]


# ── the recommended protections still apply ───────────────────────────────────
@pytest.mark.anyio
@pytest.mark.parametrize("how", ["adopt", "init_recommended", "init_strict"])
async def test_the_synthetic_credentials_stay_masked_under_every_generated_policy(tmp_path: Path, how: str) -> None:
    policy = generate_with_adopt(tmp_path) if how == "adopt" else generate_with_init(tmp_path, how.removeprefix("init_"))
    out = await minimize(tmp_path, policy, PAYLOAD)
    assert is_token(out["api_key"]) and API_KEY not in json.dumps(out)
    assert is_token(out["password"]) and PASSWORD not in json.dumps(out)
    assert is_token(out["ssn"]) and SSN not in json.dumps(out)
    assert out["customer"] == "Alice"


@pytest.mark.anyio
async def test_a_generated_adopt_policy_protects_exactly_what_the_bare_profile_protects(tmp_path: Path) -> None:
    bare = tmp_path / "bare.yaml"
    bare.write_text("version: '1'\nextends: recommended\n", encoding="utf-8")
    adopted = generate_with_adopt(tmp_path)
    keys = {"api_key": API_KEY, "password": PASSWORD, "ssn": SSN, "customer": "Alice", "margin": 0.42, "secret": SECRET}
    expected = {k: is_token(v) for k, v in (await minimize(tmp_path, bare, keys)).items()}
    actual = {k: is_token(v) for k, v in (await minimize(tmp_path, adopted, keys)).items()}
    assert actual == expected, "adopt neither adds nor removes a protection"


@pytest.mark.anyio
async def test_init_keeps_secret_protected_because_the_profile_alone_leaves_that_field_in_clear(tmp_path: Path) -> None:
    """Measured 2026-11-01: `recommended` masks api_key, password and ssn but not a field literally named `secret`.
    The previous starter protected it, so `policy init` keeps that one term. If the pack ever covers `secret`, the first assertion
    fails: then the term can be removed from the starter."""
    bare = tmp_path / "bare.yaml"
    bare.write_text("version: '1'\nextends: recommended\n", encoding="utf-8")
    assert (await minimize(tmp_path, bare, {"secret": SECRET}))["secret"] == SECRET, "the bare profile leaves `secret` in clear"
    assert is_token((await minimize(tmp_path, generate_with_init(tmp_path), {"secret": SECRET}))["secret"])
