import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from veilgate.config.client_entries import unsupported_reason, upstream_fields
from veilgate.config.policy_models import (
    ArgGuardRuleSpec,
    DetectorSpec,
    FieldAction,
    FieldRuleSpec,
    SensitiveKeyRuleSpec,
    ServerProfileRuleSpec,
    TokenizeSpec,
    ToolPolicySpec,
    UpstreamSpec,
    VeilgatePolicy,
    VerbRuleSpec,
)
from veilgate.config.upstream_ids import make_upstream_id
from veilgate.exceptions.types import ConfigError
from veilgate.utils.logging_utils import setup_logger

logger = setup_logger("veilgate.config.policy_loader")

PACKS_DIR: Path = Path(__file__).parent.parent / "packs"


def parse_yaml_mapping(text: str, name: str) -> dict[str, Any]:
    """Parse YAML text that must hold a mapping (empty text is an empty one).

    Raises:
        ConfigError: If the text is not valid YAML or not a mapping; `name` says which file it came from.
    """
    try:
        content = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ConfigError(safe_message=f"Malformed YAML syntax in '{name}': {e}", details={"file": name}) from e
    if content is None:
        return {}
    if not isinstance(content, dict):
        raise ConfigError(safe_message=f"YAML file '{name}' must contain a top-level mapping.", details={"file": name})
    return content


def _without_internal_fields(settings: dict[str, Any]) -> dict[str, Any]:
    """Drop the fields that only the loader fills in. A policy change review does not list them, so an edit could hide in them."""
    kept = {name: value for name, value in settings.items() if not str(name).startswith("loaded_")}
    if isinstance(kept.get("tools"), list):
        kept["tools"] = [
            {name: value for name, value in rule.items() if name != "shapes_results_only"} if isinstance(rule, dict) else rule
            for rule in kept["tools"]
        ]
    return kept


def load_yaml_file(path: Path) -> dict[str, Any]:
    """Safely parse a YAML file into a dictionary.

    Args:
        path: Path to YAML file.

    Returns:
        Parsed dictionary content.

    Raises:
        ConfigError: If file cannot be read or contains invalid YAML syntax.
    """
    try:
        if not path.exists():
            return {}
        return parse_yaml_mapping(path.read_text(encoding="utf-8"), path.name)
    except OSError as e:
        raise ConfigError(
            safe_message=f"Failed to read file '{path.name}': {e}",
            details={"file": str(path)},
        ) from e


def load_mcp_json(path: Path) -> list[UpstreamSpec]:
    """Parse client mcp.json configuration into UpstreamSpec objects."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        raise ConfigError(
            safe_message=f"Failed to read mcp.json at '{path}': {e}",
            details={"file": str(path)},
        ) from e

    servers = data.get("mcpServers", {})
    entries = {name: definition for name, definition in servers.items() if name.lower() != "veilgate"}
    problems = [f"'{name}' {reason}" for name, definition in entries.items() if (reason := unsupported_reason(definition)) is not None]
    if problems:
        raise ConfigError(
            safe_message=f"Unsupported servers in '{path.name}': " + "; ".join(problems),
            details={"file": str(path)},
        )
    upstreams: list[UpstreamSpec] = []
    for srv_id, srv_def in entries.items():
        upstreams.append(
            UpstreamSpec.model_validate(
                {
                    "id": make_upstream_id(srv_id, {u.id for u in upstreams}),
                    "source_name": srv_id,
                    **upstream_fields(srv_def),
                }
            )
        )
    return upstreams


class PolicyLoader:
    """Manages loading, validation, compilation, and live reloading of Veilgate policies."""

    def __init__(
        self,
        policy_path: Path | None = None,
        from_mcp_json: Path | None = None,
        packs_dir: Path | None = None,
    ) -> None:
        self.policy_path: Path | None = policy_path
        self.from_mcp_json_path: Path | None = from_mcp_json
        self.packs_dir: Path = packs_dir or PACKS_DIR
        self._cached_policy: VeilgatePolicy | None = None
        self.loaded_text: str | None = None  # the policy.yaml text the cached policy was compiled from

    def read_text(self) -> str | None:
        """The current text of policy.yaml, or None when there is no file."""
        if not self.policy_path or not self.policy_path.exists():
            return None
        try:
            return self.policy_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError(safe_message=f"Failed to read file '{self.policy_path.name}': {e}", details={"file": str(self.policy_path)}) from e

    def compile(self, text: str) -> VeilgatePolicy:
        """Validate a policy text and compile it with the declarative rule packs in packs/*.yaml. Nothing is cached."""
        name = self.policy_path.name if self.policy_path else "policy"
        settings = _without_internal_fields(parse_yaml_mapping(text, name))
        try:
            policy = VeilgatePolicy.model_validate(settings)
        except ValidationError as e:
            raise ConfigError(safe_message=f"Policy validation failed: {e}", details={"policy_path": str(self.policy_path)}) from e
        self._compile_flat_keywords(policy)
        self._load_packs(policy)
        return policy

    def use(self, text: str | None, policy: VeilgatePolicy) -> None:
        """Make `policy`, compiled from `text`, the one that `load` returns."""
        self.loaded_text, self._cached_policy = text, policy

    def load(self, force_reload: bool = False) -> VeilgatePolicy:
        """Load, compile, and validate the policy: policy.yaml plus the declarative rule packs in packs/*.yaml."""
        if self._cached_policy is not None and not force_reload:
            return self._cached_policy

        # Zero-file MCP JSON mode: synthesize policy from mcp.json
        if self.from_mcp_json_path:
            upstreams = load_mcp_json(self.from_mcp_json_path)
            policy = VeilgatePolicy(
                version="1",
                extends="recommended",
                upstreams=upstreams,
            )
            self._compile_flat_keywords(policy)
            self._load_packs(policy)
            self._cached_policy = policy
            logger.info(
                f"SUCCESS | Policy synthesized in-memory from {self.from_mcp_json_path.name} "
                f"with {len(policy.upstreams)} upstreams"
            )
            return policy

        text = self.read_text()
        policy = self.compile(text or "")
        self.use(text, policy)
        source_name = self.policy_path.name if self.policy_path else "in-memory"
        logger.info(
            f"SUCCESS | Policy compiled successfully from {source_name} "
            f"with {len(policy.upstreams)} upstreams, {len(policy.tools)} tool overrides, "
            f"and {len(policy.loaded_detectors)} active PII detectors"
        )
        return policy

    def _compile_flat_keywords(self, policy: VeilgatePolicy) -> None:
        """Expand flat protect and drop keyword lists into synthetic field rules."""
        synthetic_field_rules: list[FieldRuleSpec] = []

        for keyword in policy.protect:
            clean_kw = keyword.strip()
            if not clean_kw:
                continue
            synthetic_field_rules.append(
                FieldRuleSpec(
                    path=f"$..{clean_kw}",
                    action=FieldAction.TOKENIZE,
                    tokenize=TokenizeSpec(
                        token_type=clean_kw.upper(),
                        allowed_sinks="trusted_read",
                        allow_external_egress=False,
                    ),
                )
            )

        for keyword in policy.drop:
            clean_kw = keyword.strip()
            if not clean_kw:
                continue
            synthetic_field_rules.append(
                FieldRuleSpec(
                    path=f"$..{clean_kw}",
                    action=FieldAction.DROP,
                )
            )

        if synthetic_field_rules:
            global_tool_spec = ToolPolicySpec(
                match="*.*",
                allow=True,
                field_rules=synthetic_field_rules,
                shapes_results_only=True,
            )
            policy.tools.append(global_tool_spec)

    def _load_packs(self, policy: VeilgatePolicy) -> None:
        """Dynamically load and compile all declarative YAML rule packs."""
        if not self.packs_dir.exists():
            return

        for pack_file in self.packs_dir.glob("*.yaml"):
            pack_data = load_yaml_file(pack_file)
            if not pack_data:
                continue

            # 1. PII detectors (pii-global, pii-india)
            if "detectors" in pack_data and isinstance(pack_data["detectors"], list):
                for d in pack_data["detectors"]:
                    try:
                        policy.loaded_detectors.append(DetectorSpec.model_validate(d))
                    except Exception as e:
                        logger.warning(f"Failed to parse detector {d.get('id')} in {pack_file.name}: {e}")

            # 2. Sensitive key stems (sensitive-keys)
            if "rules" in pack_data and isinstance(pack_data["rules"], list):
                for r in pack_data["rules"]:
                    if "stems" in r:
                        try:
                            policy.loaded_sensitive_keys.append(SensitiveKeyRuleSpec.model_validate(r))
                        except Exception as e:
                            logger.warning(f"Failed to parse sensitive key rule in {pack_file.name}: {e}")
                    elif "capability" in r:
                        # 4. Verb rules (core-verbs)
                        try:
                            policy.loaded_verb_rules.append(VerbRuleSpec.model_validate(r))
                        except Exception as e:
                            logger.warning(f"Failed to parse verb rule in {pack_file.name}: {e}")
                    elif "trust" in r:
                        # 5. Server profiles (server-profiles)
                        try:
                            policy.loaded_server_profiles.append(ServerProfileRuleSpec.model_validate(r))
                        except Exception as e:
                            logger.warning(f"Failed to parse server profile in {pack_file.name}: {e}")

            # 3. Bloat HTTP keys (bloat-http)
            if "drop_keys" in pack_data and isinstance(pack_data["drop_keys"], list):
                for k in pack_data["drop_keys"]:
                    policy.loaded_bloat_keys.add(k.lower())

            # 6. Argument guards (arg-guards)
            if "guards" in pack_data and isinstance(pack_data["guards"], list):
                for g in pack_data["guards"]:
                    try:
                        policy.loaded_arg_guards.append(ArgGuardRuleSpec.model_validate(g))
                    except Exception as e:
                        logger.warning(f"Failed to parse arg guard in {pack_file.name}: {e}")

    def allow_always(self, pattern: str) -> str:
        """Save an "Allow always" choice as an allow rule at the top of policy.yaml's tools, then reload. Returns the new text of the file.

        Refused when the file is no longer the text in force: rewriting it would turn an edit nobody reviewed into the accepted policy.
        """
        if not self.policy_path:
            raise ConfigError(safe_message="Cannot save an Allow always grant: the policy is not backed by a file.", details={})
        self.load()
        text = self.read_text()
        if text != self.loaded_text:
            raise ConfigError(
                safe_message=f"The Allow always choice was not saved: '{self.policy_path.name}' has changes that were not reviewed yet.",
                details={"file": str(self.policy_path)},
            )
        try:
            user_raw = parse_yaml_mapping(text or "", self.policy_path.name)
            tools_list: list[dict[str, Any]] = user_raw.get("tools", [])
            existing = next((r for r in tools_list if str(r.get("match", "")).lower() == pattern.lower()), None)
            if existing is not None:
                existing["allow"] = True
                existing["require_approval"] = False
            else:
                tools_list.insert(0, {"match": pattern, "allow": True, "require_approval": False})
            user_raw["tools"] = tools_list
            new_text: str = yaml.safe_dump(user_raw, sort_keys=False)
            self.policy_path.write_text(new_text, encoding="utf-8")
        except OSError as e:
            raise ConfigError(
                safe_message=f"Failed to save the grant to '{self.policy_path.name}': {e}",
                details={"file": str(self.policy_path)},
            ) from e
        self.use(new_text, self.compile(new_text))
        logger.info(f"SUCCESS | Allow always saved for {pattern} in {self.policy_path.name}")
        return new_text
