"""W2: valid, collision-safe upstream ids, original server names kept (`source_name`), and how that works with `adopt` (W1).

Synthetic configs only, in tmp_path.
"""

import json
import re
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from veilgate.adopt import list_backups
from veilgate.cli import app
from veilgate.config.policy_loader import load_mcp_json
from veilgate.config.policy_models import UpstreamSpec
from veilgate.config.upstream_ids import make_upstream_id
from veilgate.services.models import ToolRef

runner = CliRunner()
ID_PATTERN = re.compile(r"^[a-z][a-z0-9]{1,23}$")
THIRTY = "abcdefghij-klmnopqrst-uvwxyz-0123"  # 33 characters, 30 after dropping the hyphens


# ── the function ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("my-notes", "mynotes"),
        ("My_Notes", "mynotes"),
        ("1password", "s1password"),
        ("123", "s123"),
        ("a", "ax"),
        ("", "upstream"),
        ("___", "upstream"),
        ("é", "upstream"),
        (THIRTY, "abcdefghijklmnopqrstuvwx"),
    ],
)
def test_names_become_valid_ids(name: str, expected: str) -> None:
    assert make_upstream_id(name) == expected
    UpstreamSpec(id=make_upstream_id(name))


def test_a_clash_gets_a_numeric_suffix_and_the_first_keeps_the_plain_id() -> None:
    assert make_upstream_id("notes", {"notes"}) == "notes2"
    assert make_upstream_id("notes", {"notes", "notes2"}) == "notes3"
    assert make_upstream_id("notes", {"notes2"}) == "notes"


def test_a_long_id_is_shortened_to_fit_its_suffix() -> None:
    long_id = make_upstream_id(THIRTY)
    assert len(long_id) == 24
    taken = {long_id}
    for _ in range(12):
        new = make_upstream_id(THIRTY, taken)
        assert ID_PATTERN.match(new) and new not in taken
        taken.add(new)
    assert any(len(i) == 24 and i.endswith("12") for i in taken)


@given(name=st.text(max_size=60), taken=st.sets(st.from_regex(ID_PATTERN, fullmatch=True), max_size=30))
def test_any_name_gives_a_valid_unused_deterministic_id(name: str, taken: set[str]) -> None:
    result = make_upstream_id(name, taken)
    assert ID_PATTERN.match(result)
    assert result not in taken
    assert result == make_upstream_id(name, set(taken))
    UpstreamSpec(id=result)


def test_the_id_never_contains_an_underscore_so_exposed_tool_names_parse() -> None:
    for name in ["my_notes", "a_b_c", "__x__", "tool_server"]:
        server = make_upstream_id(name)
        ref = ToolRef.parse(f"{server}_get_thing")
        assert (ref.server, ref.tool) == (server, "get_thing")


# ── from_mcp_json shares it ───────────────────────────────────────────────────
def test_load_mcp_json_gives_distinct_valid_ids_and_keeps_the_names(tmp_path: Path) -> None:
    config = tmp_path / "mcp.json"
    names = ["my-notes", "my_notes", "1password", "x", THIRTY]
    config.write_text(json.dumps({"mcpServers": {n: {"command": "python", "args": [f"{i}.py"]} for i, n in enumerate(names)}}), encoding="utf-8")
    specs = load_mcp_json(config)
    assert [s.id for s in specs] == ["mynotes", "mynotes2", "s1password", "xx", "abcdefghijklmnopqrstuvwx"]
    assert [s.source_name for s in specs] == names


# ── with adopt (W1) ───────────────────────────────────────────────────────────
DEF = {"command": "python", "args": ["server.py"]}
SERVERS = {
    "my-notes": {**DEF, "args": ["notes.py"]},
    "1password": {**DEF, "args": ["vault.py"]},
    THIRTY: {**DEF, "args": ["long.py"]},
    "x": {**DEF, "args": ["x.py"]},
    "my_notes": {**DEF, "args": ["notes2.py"]},
}
EXPECTED = {
    "my-notes": "mynotes",
    "1password": "s1password",
    THIRTY: "abcdefghijklmnopqrstuvwx",
    "x": "xx",
    "my_notes": "mynotes2",
}


class Project:
    def __init__(self, tmp_path: Path, name: str = ".mcp.json") -> None:
        self.dir = tmp_path
        self.client = tmp_path / name
        self.policy = tmp_path / "policy.yaml"

    def write_client(self, servers: dict[str, object]) -> None:
        self.client.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")

    def adopt(self, *extra: str) -> object:
        return runner.invoke(app, ["adopt", "--mcp-json", str(self.client), "-o", str(self.policy), *extra])

    def upstreams(self) -> list[dict[str, object]]:
        return yaml.safe_load(self.policy.read_text(encoding="utf-8"))["upstreams"]


def test_adopting_awkward_names_writes_a_policy_that_validates_and_keeps_the_names(tmp_path: Path) -> None:
    """The B2 case: `my-notes` used to produce an id that failed `veilgate validate`."""
    project = Project(tmp_path)
    project.write_client({n: {"type": "stdio", **d} for n, d in SERVERS.items()})
    result = project.adopt()
    assert result.exit_code == 0, result.output
    assert {u["source_name"]: u["id"] for u in project.upstreams()} == EXPECTED
    assert runner.invoke(app, ["validate", "--config", str(project.policy)]).exit_code == 0
    for name, upstream_id in EXPECTED.items():
        assert f"{name} -> {upstream_id} -> tools exposed as {upstream_id}_<tool>" in result.output


def test_restore_gives_the_original_names_back(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({n: {"type": "stdio", **d} for n, d in SERVERS.items()})
    original = project.client.read_bytes()
    assert project.adopt().exit_code == 0
    assert list(json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"]) == ["veilgate"]
    assert project.adopt("--restore").exit_code == 0
    assert project.client.read_bytes() == original
    assert list(json.loads(project.client.read_text(encoding="utf-8"))["mcpServers"]) == list(SERVERS)
    assert {u["source_name"] for u in project.upstreams()} == set(SERVERS), "the policy still records the original names"


def test_adopting_the_same_server_again_keeps_its_id_and_does_not_duplicate_it(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"my-notes": SERVERS["my-notes"], "my_notes": SERVERS["my_notes"]})
    assert project.adopt().exit_code == 0
    project.write_client({"my_notes": SERVERS["my_notes"]})
    result = project.adopt()
    assert result.exit_code == 0, result.output
    assert [(u["id"], u["source_name"]) for u in project.upstreams()] == [("mynotes", "my-notes"), ("mynotes2", "my_notes")]
    assert "my_notes -> mynotes2 -> tools exposed as mynotes2_<tool> (kept, stdio)" in result.output


def test_a_new_name_that_maps_to_a_taken_id_with_another_definition_is_refused_not_guessed(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"my-notes": SERVERS["my-notes"]})
    assert project.adopt().exit_code == 0
    before = project.policy.read_bytes()
    project.write_client({"MyNotes": {**DEF, "args": ["somewhere_else.py"]}})
    result = project.adopt()
    assert result.exit_code == 1
    assert "mynotes" in result.output
    assert project.policy.read_bytes() == before


def test_a_later_name_for_a_taken_id_is_refused_even_though_suffixed_ids_exist(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({"mynotes": SERVERS["my-notes"], "my_notes": SERVERS["my_notes"]})
    assert project.adopt().exit_code == 0
    project.write_client({"my.notes": {**DEF, "args": ["third.py"]}})
    # `my.notes` also becomes `mynotes`, which another definition holds: refused, never silently suffixed against existing ids
    assert project.adopt().exit_code == 1
    assert [u["id"] for u in project.upstreams()] == ["mynotes", "mynotes2"]


def test_the_policy_with_source_names_still_loads_for_the_gateway(tmp_path: Path) -> None:
    project = Project(tmp_path)
    project.write_client({n: {"type": "stdio", **d} for n, d in SERVERS.items()})
    assert project.adopt().exit_code == 0
    assert len(list_backups(project.client)) == 1
    result = runner.invoke(app, ["validate", "--config", str(project.policy)])
    assert "Upstreams (5)" in result.output
