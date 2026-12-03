"""Unit tests for PolicyLoader 3-layer compilation and auto-expansion."""

from pathlib import Path

import pytest

from veilgate.config.policy_loader import PolicyLoader
from veilgate.config.policy_models import FieldAction
from veilgate.exceptions.types import ConfigError


def test_load_non_existent_policy_returns_default(tmp_path: Path) -> None:
    """Verify loading non-existent policy.yaml yields clean default policy."""
    policy_file = tmp_path / "policy.yaml"
    loader = PolicyLoader(policy_path=policy_file)
    policy = loader.load()

    assert policy.version == "1"
    assert policy.extends == "recommended"
    assert policy.default_tool_allow is True
    assert len(policy.upstreams) == 0


def test_compile_flat_keywords_into_deep_wildcards(tmp_path: Path) -> None:
    """Verify flat protect and drop lists expand to deep synthetic field rules."""
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        """
version: "1"
upstreams:
  - id: invoicedb
    transport: stdio
    command: python
protect:
  - deal_margin
  - ssn_backup
drop:
  - internal_uuid
""",
        encoding="utf-8",
    )

    loader = PolicyLoader(policy_path=policy_file)
    policy = loader.load()

    assert len(policy.upstreams) == 1
    # Check synthetic tool rule was created
    synthetic_tool = next((t for t in policy.tools if t.match == "*.*"), None)
    assert synthetic_tool is not None
    assert len(synthetic_tool.field_rules) == 3

    paths = [r.path for r in synthetic_tool.field_rules]
    actions = [r.action for r in synthetic_tool.field_rules]
    assert "$..deal_margin" in paths
    assert "$..ssn_backup" in paths
    assert "$..internal_uuid" in paths
    assert FieldAction.TOKENIZE in actions
    assert FieldAction.DROP in actions


def test_allow_always_writes_a_rule_into_policy_yaml_and_reloads(tmp_path: Path) -> None:
    """Verify an Allow always choice is saved as an allow rule in policy.yaml and applies immediately."""
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("version: '1'" + chr(10), encoding="utf-8")

    loader = PolicyLoader(policy_path=policy_file)
    assert loader.load().tools == []

    loader.allow_always("invoicedb.compare_*:account")

    rule = loader.load().tools[0]
    assert (rule.match, rule.allow, rule.require_approval) == ("invoicedb.compare_*:account", True, False)
    assert not (tmp_path / "policy.learned.yaml").exists()

    loader.allow_always("invoicedb.compare_*:account")
    assert len(loader.load().tools) == 1, "saving the same grant twice does not duplicate the rule"


def test_malformed_yaml_raises_config_error(tmp_path: Path) -> None:
    """Verify broken YAML syntax raises ConfigError."""
    policy_file = tmp_path / "broken.yaml"
    policy_file.write_text("version: [unclosed list", encoding="utf-8")

    loader = PolicyLoader(policy_path=policy_file)
    with pytest.raises(ConfigError):
        loader.load()
