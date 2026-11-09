"""Adopt upstream MCP servers from a client config into a Veilgate policy: merge, back up, restore.

Rules (decisions D1, D2 in the implementation plan):
- An existing policy is edited in place: the new upstreams are inserted as text, so comments, key order and layout survive. If the
  file's layout is not one this can edit safely, adoption is refused and nothing is changed (it never re-dumps a user's file).
- Every file that is about to be changed is first copied to a new timestamped backup, taken from the exact bytes the plan was
  based on. Backups are written atomically, never overwritten and never deleted.
- Files are written atomically (temp file, then replace), so a failed write leaves the old file in place.
- Adopt and restore hold a lock file per client config and policy; a file that changed since it was read is not overwritten.
- `restore` puts a client config back from a backup and leaves the policy file alone.
- Secret values (every `env` value of a stdio server, every `headers` value of a remote one) never go into the policy in plaintext: each is stored in
  the OS keyring and the policy holds `secret:<upstream>/<env|header>/<KEY>`; with no usable keyring (or `--no-keyring`) the policy holds a
  `${VEILGATE_...}` environment reference and the report names the variables to set. A value the client already wrote as `${NAME}` is kept as that
  reference. Nothing is stored until the launcher check has passed; if storing or writing fails, what was stored is removed again.
- Only entries the policy can hold completely are migrated (stdio, http, sse). Any other entry (auth headers, OAuth, a url with
  credentials, an unknown transport or setting, env-var expansion, no command and no url) makes the whole run refuse before anything
  is written. The only way past that is `--leave-direct NAME`: the entry stays in the client config, is recorded in the policy as
  `unprotected_servers`, and is reported as UNPROTECTED on every run and logged by the gateway at every start.

Known limits: the lock is a plain lock file (a crashed run leaves it behind; the error says which file to delete); a file changed by
another program between the final check and the replace is not detected; a dry run hides `env` and `headers` values, not `args`.
"""

import contextlib
import copy
import difflib
import glob
import json
import os
import re
import shutil
import tempfile
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, SecretStr

from veilgate.config.client_entries import unsupported_reason, upstream_fields
from veilgate.config.upstream_ids import make_upstream_id
from veilgate.exceptions import ConfigError
from veilgate.launcher import Launcher, resolve_launcher
from veilgate.upstream_secrets import (
    KEYRING_PREFIX,
    PendingSecret,
    SecretError,
    SecretStore,
    env_reference,
    env_var_for,
    environment_names,
    keyring_reference,
    new_scope,
    secret_name,
)
from veilgate.utils.redact import mask_url

GATEWAY_NAME = "veilgate"
BACKUP_MARK = ".veilgate.bak"
LOCK_SUFFIX = ".veilgate.lock"
SECRET_KEYS = ("env", "headers")

# A new policy is `recommended` plus the upstreams, with no invented protect/drop terms (W5): the pack protects credentials and PII on
# its own, and a made-up business term protects nothing in a real setup.
STARTER_POLICY: dict[str, object] = {
    "version": "1",
    "extends": "recommended",
}

_EMPTY_VALUE = re.compile(r"[ \t]*(?:\[[ \t]*\])?[ \t]*(#.*)?$")


class ServerMapping(BaseModel):
    """One client server and the upstream id it is exposed as (its tools become `<id>_<tool>`)."""

    name: str
    id: str
    status: Literal["added", "kept"]
    transport: str


class AdoptionPlan(BaseModel):
    """What `adopt` would do. `policy_text` and `client_text` are None when that file needs no change."""

    added: list[str] = Field(default_factory=list, description="Upstream ids appended to the policy.")
    kept: list[str] = Field(default_factory=list, description="Upstream ids that were already in the policy and stay as they are.")
    servers: list[ServerMapping] = Field(default_factory=list, description="Every client server taken over, in client order.")
    direct: list[str] = Field(default_factory=list, description="Client servers that stay outside Veilgate (left direct on purpose).")
    policy_text: str | None = None
    client_text: str | None = None
    launcher: Launcher | None = Field(default=None, description="The launcher behind a gateway entry this run creates (None when the client already has one).")
    secrets: list[PendingSecret] = Field(default_factory=list, description="Values moved out of the config: stored in the keyring, or left to the user as environment variables.")
    env_references: list[str] = Field(default_factory=list, description="`${NAME}` variables the client config already used; kept as references.")


class RestoreResult(BaseModel):
    """What `restore` did."""

    restored_from: Path
    safety_backup: Path | None
    servers: list[str]


def read_if_exists(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def parse_policy(text: str, path: Path) -> dict[str, object]:
    """Parse a policy file's text into a mapping; refuse anything that is not one."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ConfigError(f"Existing policy '{path}' cannot be read, nothing was changed: {e}") from e
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Existing policy '{path}' is not a mapping, nothing was changed.")
    return data


def _upstream_spec(name: str, upstream_id: str, definition: dict[str, object], transport: str | None) -> dict[str, object]:
    return {"id": upstream_id, **upstream_fields(definition, transport), "source_name": name}


def _same_definition(existing: dict[str, object], spec: dict[str, object]) -> bool:
    """Same server apart from its secret values (those are compared by `_match_existing`)."""
    return (
        existing.get("transport", "stdio") == spec["transport"]
        and existing.get("command") == spec.get("command")
        and existing.get("url") == spec.get("url")
        and (existing.get("args") or []) == spec.get("args", [])
    )


def _compare_secret_values(existing_values: object, client_values: object, store: SecretStore) -> tuple[bool, list[PendingSecret]]:
    """Do the policy's env or header values stand for what the client config holds? Returns (same, secrets to store again).

    A literal or an identical reference is the same. A `secret:` reference is the same if the keyring holds the client's value, or holds nothing
    (then the value is stored again). A `${NAME}` reference that an adopt without a keyring wrote cannot be compared and counts as the same.
    """
    current_values = existing_values if isinstance(existing_values, dict) else {}
    wanted = client_values if isinstance(client_values, dict) else {}
    if set(current_values) != set(wanted):
        return False, []
    repairs: list[PendingSecret] = []
    for key, client_value in wanted.items():
        current = str(current_values[key])
        if current == client_value:
            continue
        if current.startswith(KEYRING_PREFIX):
            name = current[len(KEYRING_PREFIX) :]
            stored = store.get(name)
            if stored is None:
                repairs.append(PendingSecret(name=name, env_var=env_var_for(name), value=SecretStr(str(client_value)), store="keyring"))
                continue
            if stored == client_value:
                continue
            return False, []
        if environment_names(current) and not environment_names(str(client_value)):
            continue
        return False, []
    return True, repairs


def _match_existing(existing: dict[str, object], probe: dict[str, object], store: SecretStore) -> list[PendingSecret] | None:
    """None if `existing` is another server or the same one changed; else the secrets that must be stored again (usually none)."""
    if not _same_definition(existing, probe):
        return None
    repairs: list[PendingSecret] = []
    for field in ("env", "headers"):
        same, fixes = _compare_secret_values(existing.get(field), probe.get(field), store)
        if not same:
            return None
        repairs += fixes
    return repairs


def _externalize(spec: dict[str, object], keyring_available: bool, scope: str) -> tuple[dict[str, object], list[PendingSecret], list[str]]:
    """Replace every env and header value by a reference. Returns (spec with references, values to store, `${NAME}` variables kept)."""
    upstream_id = str(spec["id"])
    result = dict(spec)
    pending: list[PendingSecret] = []
    kept: list[str] = []
    for field, kind in (("env", "env"), ("headers", "header")):
        values = spec.get(field)
        if not isinstance(values, dict) or not values:
            continue
        replaced: dict[str, str] = {}
        for key, value in values.items():
            text = str(value)
            names = environment_names(text)
            if names:  # the client already refers to environment variables: keep that, it is not a secret value
                replaced[key] = text
                kept.extend(names)
            elif text == "":
                replaced[key] = text
            else:
                name = secret_name(scope, upstream_id, kind, key)
                var = env_var_for(name)
                replaced[key] = keyring_reference(name) if keyring_available else env_reference(var)
                pending.append(PendingSecret(name=name, env_var=var, value=SecretStr(text), store="keyring" if keyring_available else "env"))
        result[field] = replaced
    return result, pending, kept


def _case_duplicates(definition: dict[str, object]) -> str | None:
    """env and header names that differ only by case are one name to Windows and to HTTP: refuse, do not guess which value wins."""
    for field in ("env", "headers"):
        values = definition.get(field)
        if isinstance(values, dict):
            seen: dict[str, str] = {}
            for key in values:
                if str(key).casefold() in seen:
                    return f"has {field} names that differ only by case ({seen[str(key).casefold()]}, {key}), so their secrets would collide"
                seen[str(key).casefold()] = str(key)
    return None


def _secret_collisions(pending: list[PendingSecret], existing_by_id: Mapping[object, dict[str, object]], store: SecretStore) -> list[str]:
    """Collisions between secret references, found before anything is written: two references that would use the same environment variable
    (among the new ones and those already in the policy), and a keyring entry that already holds a different value. Names only, never values.
    A keyring entry that already holds exactly the value is marked `already_stored`."""
    owners: dict[str, set[str]] = {}
    for secret in pending:
        owners.setdefault(secret.env_var, set()).add(secret.name)
    for upstream in existing_by_id.values():
        for field in ("env", "headers"):
            values = upstream.get(field)
            for value in (values.values() if isinstance(values, dict) else ()):
                text = str(value)
                if text.startswith(KEYRING_PREFIX):
                    owners.setdefault(env_var_for(text[len(KEYRING_PREFIX) :]), set()).add(text[len(KEYRING_PREFIX) :])
                for var in environment_names(text):
                    if var.startswith("VEILGATE_"):
                        owners.setdefault(var, set()).add("${" + var + "}")
    problems = [f"secret references {', '.join(sorted(names))} would all use the environment variable {var}" for var, names in sorted(owners.items()) if len(names) > 1]
    for secret in pending:
        if secret.store != "keyring":
            continue
        current = store.get(secret.name)
        if current is None:
            continue
        if current == secret.value.get_secret_value():
            secret.already_stored = True
        else:
            problems.append(f"the OS keyring already holds a different value for '{secret.name}' and it is not overwritten (remove that entry first)")
    return problems


def _insert_scalar(text: str, key_name: str, value: str) -> str | None:
    """Add `key_name: value` at the end of the policy text, touching no other line. None if the key is already there."""
    if re.search(rf"^{re.escape(key_name)}[ \t]*:", text, re.MULTILINE):
        return None
    newline = "\r\n" if "\r\n" in text else "\n"
    body = text if not text or text.endswith("\n") else text + newline
    return f"{body}{key_name}: {value}{newline}"


def store_secrets(secrets: list[PendingSecret], store: SecretStore) -> list[str]:
    """Put the keyring-bound values into the OS keyring. Returns the names this call created.

    An entry that already holds the same value is left alone, one that holds another value is never overwritten, so a rollback can only ever
    remove what this call created and no pre-existing secret is changed or lost. On any failure the created entries are removed again.
    """
    created: list[str] = []
    try:
        for secret in secrets:
            if secret.store != "keyring" or secret.already_stored:
                continue
            value = secret.value.get_secret_value()
            current = store.get(secret.name)
            if current == value:
                continue
            if current is not None:
                raise SecretError(f"the OS keyring already holds a different value for '{secret.name}'; it was not overwritten")
            store.set(secret.name, value)
            created.append(secret.name)
    except SecretError as e:
        remove_secrets(created, store)
        raise ConfigError(f"Could not store a secret: {e}. Nothing was changed.") from e
    return created


def remove_secrets(names: list[str], store: SecretStore) -> None:
    for name in names:
        store.delete(name)


def _gateway_config_arg(entry: object) -> str | None:
    """The `--config` value of an existing veilgate client entry, if it names one."""
    args = entry.get("args") if isinstance(entry, dict) else None
    if not isinstance(args, list):
        return None
    for i, arg in enumerate(args):
        if arg in ("--config", "-c") and i + 1 < len(args):
            return str(args[i + 1])
        if isinstance(arg, str) and arg.startswith("--config="):
            return arg.split("=", 1)[1]
    return None


def _is_content(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def _insert_list(text: str, key_name: str, items: Sequence[object]) -> str | None:
    """Insert `items` into the top-level list `key_name` of `text`, touching no other line. None if the layout is unsupported."""
    key_pattern = re.compile(rf"{re.escape(key_name)}[ \t]*:(.*)$")
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.replace("\r\n", "\n").split("\n")
    block = yaml.safe_dump(list(items), sort_keys=False).rstrip("\n").split("\n")
    matches = [i for i, line in enumerate(lines) if key_pattern.match(line)]
    if len(matches) > 1:
        return None

    if not matches:
        if lines and lines[-1] == "":
            lines.pop()
        lines += [f"{key_name}:", *block, ""]
        return newline.join(lines)

    key = matches[0]
    rest = key_pattern.match(lines[key])
    assert rest is not None
    end = key + 1
    while end < len(lines):
        line = lines[end]
        if _is_content(line) and not line[0].isspace() and not (line.startswith("- ") or line == "-"):
            break
        end += 1
    entries = [i for i in range(key + 1, end) if _is_content(lines[i])]

    empty = _EMPTY_VALUE.match(rest.group(1))
    if not empty:
        return None
    if not entries:
        comment = f" {empty.group(1)}" if empty.group(1) else ""
        lines[key : key + 1] = [f"{key_name}:{comment}", *block]
        return newline.join(lines)
    if "[" in rest.group(1):
        return None
    first = re.match(r"([ \t]*)(?:- |-$)", lines[entries[0]])
    if first is None:
        return None
    lines[entries[-1] + 1 : entries[-1] + 1] = [first.group(1) + line if line else line for line in block]
    return newline.join(lines)


def plan_adoption(
    client_config: dict[str, object],
    policy_text: str | None,
    policy_path: Path,
    leave_direct: Collection[str] = (),
    transports: Mapping[str, str] | None = None,
    launcher: Launcher | None = None,
    secret_store: SecretStore | None = None,
    use_keyring: bool = True,
) -> AdoptionPlan:
    """Decide what to add to the policy and how to rewire the client. Pure: reads and writes nothing.

    Raises ConfigError, naming every problem, if any server to adopt is unsupported or collides; then nothing may be written.
    `leave_direct` names servers that stay in the client config outside Veilgate; they are recorded in the policy.
    `transports` maps a url server's name to `http` or `sse`, for entries that do not declare a `type` (the transport is never guessed).
    """
    transports = transports or {}
    servers = client_config.get("mcpServers", {})
    if not isinstance(servers, dict):
        raise ConfigError("Client config 'mcpServers' is not an object, nothing was changed.")
    others = {name: definition for name, definition in servers.items() if name.lower() != GATEWAY_NAME}
    unknown = sorted(set(leave_direct) - set(others))
    if unknown:
        raise ConfigError(f"--leave-direct names no server in the client config ({', '.join(unknown)}); nothing was changed.")
    bad_choices = sorted(f"{name}={value}" for name, value in transports.items() if value not in ("http", "sse"))
    if bad_choices:
        raise ConfigError(f"--transport takes http or sse ({', '.join(bad_choices)}); nothing was changed.")
    unknown_transport = sorted(set(transports) - set(others))
    if unknown_transport:
        raise ConfigError(f"--transport names no server in the client config ({', '.join(unknown_transport)}); nothing was changed.")
    if not others:
        return AdoptionPlan()

    existing = parse_policy(policy_text, policy_path) if policy_text is not None else None
    recorded = (existing or {}).get("unprotected_servers") or []
    if not isinstance(recorded, list):
        raise ConfigError("Existing policy 'unprotected_servers' is not a list, nothing was changed.")
    direct = [name for name in others if name in leave_direct or name in recorded]
    new_direct = [name for name in direct if name not in recorded]
    to_adopt = {name: definition for name, definition in others.items() if name not in direct}

    gateway_key = next((name for name in servers if name.lower() == GATEWAY_NAME), None)
    gateway_entry = servers[gateway_key] if gateway_key is not None else None
    wired_to = _gateway_config_arg(gateway_entry)
    if to_adopt and wired_to is not None and Path(wired_to).resolve() != policy_path.resolve():
        raise ConfigError(
            f"The client's '{gateway_key}' entry uses policy '{wired_to}', not '{policy_path}'; "
            "adopting into another file would not take effect. Nothing was changed. Pass --output with that policy."
        )

    policy = copy.deepcopy(existing) if existing is not None else copy.deepcopy(STARTER_POLICY)
    upstreams = policy.get("upstreams") or []
    if not isinstance(upstreams, list):
        raise ConfigError("Existing policy 'upstreams' is not a list, nothing was changed.")
    existing_by_id = {u["id"]: u for u in upstreams if isinstance(u, dict) and "id" in u}

    # A name is "already adopted" when an existing upstream has the same definition and either its id or its source_name matches.
    # A name whose id (or source_name) is held by an existing upstream with another definition is refused (that is a different
    # server, or the same one changed, and guessing is not safe). Names that clash only with each other get a numeric suffix.
    store = secret_store or SecretStore()
    keyring_available = use_keyring and store.available()
    scope = str(policy.get("secrets_scope") or "")
    scope_is_new = not scope
    scope = scope or new_scope()
    added: list[dict[str, object]] = []
    mapping: list[ServerMapping] = []
    problems: list[str] = []
    secrets: list[PendingSecret] = []
    env_references: list[str] = []
    taken = set(existing_by_id)
    for name, definition in to_adopt.items():
        reason = unsupported_reason(definition, transports.get(name))
        if reason is not None:
            problems.append(f"'{name}' {reason}")
            continue
        assert isinstance(definition, dict)
        duplicated = _case_duplicates(definition)
        if duplicated is not None:
            problems.append(f"'{name}' {duplicated}")
            continue
        base_id = make_upstream_id(name)
        probe = _upstream_spec(name, base_id, definition, transports.get(name))
        transport = str(probe["transport"])
        same = next(
            (
                (u, repairs)
                for u in existing_by_id.values()
                if (u.get("source_name") == name or u["id"] == base_id) and (repairs := _match_existing(u, probe, store)) is not None
            ),
            None,
        )
        if same is not None:
            mapping.append(ServerMapping(name=name, id=str(same[0]["id"]), status="kept", transport=transport))
            secrets.extend(same[1])
        elif base_id in existing_by_id or any(u.get("source_name") == name for u in existing_by_id.values()):
            problems.append(f"'{name}' becomes '{base_id}', which the policy already defines differently")
        else:
            upstream_id = make_upstream_id(name, taken)
            taken.add(upstream_id)
            spec_with_references, pending, kept_references = _externalize(_upstream_spec(name, upstream_id, definition, transports.get(name)), keyring_available, scope)
            added.append(spec_with_references)
            secrets.extend(pending)
            env_references.extend(kept_references)
            mapping.append(ServerMapping(name=name, id=upstream_id, status="added", transport=transport))
    problems.extend(_secret_collisions(secrets, existing_by_id, store))
    if problems:
        raise ConfigError(
            "Cannot adopt; nothing was changed. Unsupported or conflicting servers:\n"
            + "\n".join(f"  - {problem}" for problem in problems)
            + "\nFix those entries, or keep a server outside Veilgate on purpose with --leave-direct NAME "
            "(it then stays reachable without Veilgate)."
        )

    if existing is None or added:
        policy["upstreams"] = [*upstreams, *added]
    if new_direct:
        policy["unprotected_servers"] = [*recorded, *new_direct]
    scope_added = bool(secrets) and scope_is_new
    if scope_added:
        policy["secrets_scope"] = scope
    new_policy_text: str | None = None
    if existing is None:
        new_policy_text = render_policy(policy)
    elif added or new_direct or scope_added:
        assert policy_text is not None
        edited: str | None = _insert_list(policy_text, "upstreams", added) if added else policy_text
        if new_direct and edited is not None:
            edited = _insert_list(edited, "unprotected_servers", new_direct)
        if scope_added and edited is not None:
            edited = _insert_scalar(edited, "secrets_scope", scope)
        if edited is None or parse_policy(edited, policy_path) != policy:
            raise ConfigError(
                f"Cannot update '{policy_path}' without rewriting it and losing its comments "
                "(its 'upstreams' or 'unprotected_servers' layout is not one this can edit safely). "
                "Nothing was changed; edit the file by hand."
            )
        new_policy_text = edited

    client_text: str | None = None
    new_launcher: Launcher | None = None
    if to_adopt:
        if gateway_entry is None:
            # A new entry runs exactly this build: pinned uvx for a published release, this environment's executable otherwise (W6).
            new_launcher = launcher or resolve_launcher()
            gateway_entry = new_launcher.entry(policy_path)
        rewired = copy.deepcopy(client_config)
        rewired["mcpServers"] = {
            gateway_key or GATEWAY_NAME: gateway_entry,
            **{name: servers[name] for name in direct},
        }
        client_text = render_client(rewired)
    return AdoptionPlan(
        added=[str(spec["id"]) for spec in added],
        kept=list(existing_by_id),
        servers=mapping,
        direct=direct,
        policy_text=new_policy_text,
        client_text=client_text,
        launcher=new_launcher,
        secrets=secrets,
        env_references=sorted(set(env_references)),
    )


def render_policy(policy: dict[str, object]) -> str:
    return str(yaml.safe_dump(policy, sort_keys=False))


def render_client(client_config: dict[str, object]) -> str:
    return json.dumps(client_config, indent=2)


def _mask(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: dict.fromkeys(item, "***")
            if key in SECRET_KEYS and isinstance(item, dict)
            else mask_url(item)
            if key == "url" and isinstance(item, str)
            else _mask(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_mask(item) for item in value]
    return value


def redact_secrets(value: dict[str, object]) -> dict[str, object]:
    """A copy with every `env` / `headers` value masked, for output meant to be read on a screen."""
    masked = _mask(value)
    assert isinstance(masked, dict)
    return masked


def diff_text(old: str, new: str, label: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True), f"{label} (before)", f"{label} (after)"))


def dry_run_report(plan: AdoptionPlan, client_config: dict[str, object], policy_text: str | None, client_path: Path, policy_path: Path) -> str:
    """Diffs for a dry run, with secrets masked. Policy comments are not part of the diff (the real write keeps them)."""
    parts: list[str] = []
    if plan.policy_text is not None:
        old = render_policy(redact_secrets(parse_policy(policy_text, policy_path))) if policy_text is not None else ""
        parts.append(diff_text(old, render_policy(redact_secrets(parse_policy(plan.policy_text, policy_path))), str(policy_path)))
    if plan.client_text is not None:
        parts.append(diff_text(render_client(redact_secrets(client_config)), render_client(redact_secrets(json.loads(plan.client_text))), str(client_path)))
    return "".join(parts)


def atomic_write(path: Path, data: bytes) -> None:
    """Write next to the target, then replace it; the old file survives any failure."""
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f"{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if path.exists():
            shutil.copymode(path, tmp)
        try:
            os.replace(tmp, path)
        except PermissionError as e:  # T16: on Windows a program holding the file open (a scanner, an indexer, a gateway) refuses the replace
            raise ConfigError(
                f"Could not replace '{path}': another program probably has it open, or it is read-only ({e}). "
                "The existing file was not changed and nothing was lost. Close that program and run the command again."
            ) from e
    except (OSError, ConfigError):
        tmp.unlink(missing_ok=True)
        raise


def write_backup(source: Path, data: bytes, mark: str = BACKUP_MARK) -> Path:
    """Save `data` as a new timestamped sibling of `source`, complete or not at all, never over an existing file.

    `mark` names the backup family (adopt's own by default; `handoff` keeps its backups apart so `adopt --restore` still finds the original).
    """
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    fd, tmp_name = tempfile.mkstemp(dir=source.parent, prefix=f"{source.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        for n in count():
            dest = source.with_name(f"{source.stem}{mark}.{stamp}{'' if n == 0 else f'-{n}'}{source.suffix}")
            try:
                os.link(tmp, dest)
            except FileExistsError:
                continue
            return dest
        raise AssertionError("unreachable")
    finally:
        tmp.unlink(missing_ok=True)


def list_backups(client_path: Path, mark: str = BACKUP_MARK) -> list[Path]:
    """Backups of the client config in the `mark` family, oldest first (a pre-existing un-timestamped one counts as the oldest)."""
    legacy = f"{client_path.stem}{mark}{client_path.suffix}"
    pattern = f"{glob.escape(client_path.stem)}{glob.escape(mark)}*{glob.escape(client_path.suffix)}"
    return sorted(client_path.parent.glob(pattern), key=lambda p: (p.name != legacy, p.name))


@contextlib.contextmanager
def _lock_file(lock: Path) -> Iterator[None]:
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError as e:
        try:
            holder = lock.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:  # the holder released it between our failed create and this read
            holder = "unknown"
        raise ConfigError(
            f"Another adopt or restore holds '{lock}' ({holder}). Nothing was changed. If none is running (it crashed), delete that file."
        ) from e
    try:
        os.write(fd, f"pid={os.getpid()} since={datetime.now(UTC).isoformat()}".encode())
        os.close(fd)
        yield
    finally:
        _remove_lock(lock)


def _remove_lock(lock: Path) -> None:
    """Delete the lock file. On Windows the delete fails while another process has the file open, and a contender reads it to
    name the holder, so retry for a moment (found by a stress run: without this a finished adoption died with WinError 32 and left
    a stale lock behind). If it still fails the error surfaces and names the file."""
    for _ in range(40):
        try:
            lock.unlink(missing_ok=True)
            return
        except PermissionError:
            time.sleep(0.05)
    lock.unlink(missing_ok=True)


@contextlib.contextmanager
def adoption_lock(*paths: Path) -> Iterator[None]:
    """Hold one lock file next to each path; fail at once if another adopt or restore holds any of them."""
    with contextlib.ExitStack() as stack:
        for path in sorted({p.resolve() for p in paths}):
            stack.enter_context(_lock_file(path.with_name(path.name + LOCK_SUFFIX)))
        yield


def apply_plan(plan: AdoptionPlan, client_path: Path, policy_path: Path, client_bytes: bytes, policy_bytes: bytes | None) -> list[Path]:
    """Back up, then write the policy, then rewire the client. Returns the backups written.

    `client_bytes` and `policy_bytes` are what the plan was made from; if either file has changed since, nothing is written.
    If the client write fails after the policy was written, the policy is put back to what it was (a restore, not a retry of the failed write). If that
    also fails, the policy keeps the new upstreams, the client is unchanged, and the error says so (`policy_written`); re-running is then safe.
    """
    if plan.client_text is None and plan.policy_text is None:
        return []
    changed = ConfigError("A file changed while adopting, nothing was overwritten. Run adopt again.")
    if read_if_exists(client_path) != client_bytes or read_if_exists(policy_path) != policy_bytes:
        raise changed
    backups = [write_backup(client_path, client_bytes)] if plan.client_text is not None else []
    if plan.policy_text is not None:
        if policy_bytes is not None:
            backups.append(write_backup(policy_path, policy_bytes))
        atomic_write(policy_path, plan.policy_text.encode("utf-8"))
    if plan.client_text is not None:
        if read_if_exists(client_path) != client_bytes:
            raise changed
        try:
            atomic_write(client_path, plan.client_text.encode("utf-8"))
        except ConfigError as e:
            if plan.policy_text is None:
                raise
            raise _after_failed_client_write(e, policy_path, plan.policy_text.encode("utf-8"), policy_bytes) from e
    return backups


def _after_failed_client_write(failure: ConfigError, policy_path: Path, written: bytes, before: bytes | None) -> ConfigError:
    """The policy was written and the client write was refused: put the policy back if it is still what we wrote; say exactly what state remains."""
    if read_if_exists(policy_path) != written:
        problem = f"{failure} The policy '{policy_path}' changed in the meantime and was left alone; it may already list the new upstreams."
    else:
        try:
            if before is None:
                policy_path.unlink()
            else:
                atomic_write(policy_path, before)
            return ConfigError(f"{failure} The policy '{policy_path}' was put back as it was; nothing is changed (the backups remain).")
        except (OSError, ConfigError) as undo:
            problem = (
                f"{failure} The policy '{policy_path}' already lists the new upstreams and could not be put back ({undo}); the client config is unchanged. "
                "Running the same command again is safe."
            )
    error = ConfigError(problem)
    error.policy_written = True  # type: ignore[attr-defined]  # run_adoption keeps the stored secrets: the policy refers to them
    return error


def run_adoption(
    client_path: Path,
    policy_path: Path,
    leave_direct: Collection[str] = (),
    transports: Mapping[str, str] | None = None,
    before_write: Callable[[AdoptionPlan], None] | None = None,
    secret_store: SecretStore | None = None,
    use_keyring: bool = True,
) -> tuple[AdoptionPlan, list[Path]]:
    """Lock, read, plan and apply as one step, so two adoptions cannot interleave.

    `before_write` runs after the plan and before anything is written; if it raises (ConfigError), nothing has been changed.
    """
    with adoption_lock(client_path, policy_path):
        client_bytes = client_path.read_bytes()
        policy_bytes = read_if_exists(policy_path)
        client_config = json.loads(client_bytes)
        if not isinstance(client_config, dict):
            raise ConfigError(f"Client config '{client_path}' is not a JSON object, nothing was changed.")
        store = secret_store or SecretStore()
        plan = plan_adoption(
            client_config, policy_bytes.decode("utf-8") if policy_bytes is not None else None, policy_path, leave_direct, transports,
            secret_store=store, use_keyring=use_keyring,
        )
        if before_write is not None:
            before_write(plan)
        stored = store_secrets(plan.secrets, store) if plan.policy_text is not None or plan.client_text is not None else []
        try:
            return plan, apply_plan(plan, client_path, policy_path, client_bytes, policy_bytes)
        except BaseException as e:
            if not getattr(e, "policy_written", False):  # a policy that still refers to them needs them
                remove_secrets(stored, store)  # the files were not written (or not all of them): do not leave the secrets behind
            raise


def restore(client_path: Path, backup: Path | None = None) -> RestoreResult:
    """Put the client config back from `backup` (default: the oldest). The current file is backed up first."""
    with adoption_lock(client_path):
        chosen = backup
        if chosen is None:
            backups = list_backups(client_path)
            if not backups:
                raise ConfigError(f"No backup of '{client_path}' found, nothing was changed.")
            chosen = backups[0]
        try:
            data = chosen.read_bytes()
            restored = json.loads(data)
        except (OSError, ValueError) as e:
            raise ConfigError(f"Backup '{chosen}' cannot be read as JSON, nothing was changed: {e}") from e
        if not isinstance(restored, dict):
            raise ConfigError(f"Backup '{chosen}' is not a client config, nothing was changed.")
        servers = restored.get("mcpServers", {})
        current = read_if_exists(client_path)
        safety = write_backup(client_path, current) if current is not None else None
        atomic_write(client_path, data)
        return RestoreResult(restored_from=chosen, safety_backup=safety, servers=list(servers) if isinstance(servers, dict) else [])
