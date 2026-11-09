"""Upstream secrets: held in the OS keyring, or referenced from the environment; never written into the policy in plaintext.

A value in a policy (`env` of a stdio upstream, `headers` of a remote one) is one of:
- a literal (older policies: unchanged behaviour);
- `secret:<scope>/<upstream>/<env|header>/<KEY>`: look in the OS keyring (service `veilgate-upstream-secrets`) first, then in the environment
  variable `VEILGATE_<SCOPE>_<UPSTREAM>_<ENV|HEADER>_<KEY>` (upper case, other characters replaced by `_`). The scope is a random id kept in the
  policy file (`secrets_scope`), so two projects that both have an upstream called `mail` never share a keyring entry or a variable name;
- text with `${NAME}` references (also inside a longer value, such as `Bearer ${TOKEN}`): each is read from the environment of the gateway.
A reference that cannot be resolved is an error that names the reference and never contains a value: the upstream is not started.
"""

import base64
import os
import re
from collections.abc import Mapping

import keyring
import keyring.backends.fail
import keyring.backends.null
import keyring.errors
from pydantic import BaseModel, SecretStr

SERVICE = "veilgate-upstream-secrets"
KEYRING_PREFIX = "secret:"
ENV_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ANY_BRACE_FORM = re.compile(r"\$\{[^}]*\}")


class SecretError(Exception):
    """A secret could not be stored or resolved. The message names references and variables, never values."""


class PendingSecret(BaseModel):
    """A value that adopt will move out of the config. The value is a SecretStr so it cannot show up in a repr or a log by accident."""

    name: str
    env_var: str
    value: SecretStr
    store: str  # "keyring": stored in the OS keyring; "env": the policy references `env_var` and the user sets it
    already_stored: bool = False  # the keyring already holds exactly this value: nothing to write, nothing to undo


def new_scope() -> str:
    """A random 8-character id (A-Z, 2-7) that names one policy's secrets."""
    return base64.b32encode(os.urandom(5)).decode().rstrip("=")


def secret_name(scope: str, upstream_id: str, kind: str, key: str) -> str:
    return f"{scope}/{upstream_id}/{kind}/{key}"


def env_var_for(name: str) -> str:
    return "VEILGATE_" + re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()


def keyring_reference(name: str) -> str:
    return KEYRING_PREFIX + name


def env_reference(var: str) -> str:
    return "${" + var + "}"


def environment_names(value: str) -> list[str]:
    """The `${NAME}` references inside a value."""
    return ENV_REFERENCE.findall(value)


def has_unsupported_reference_form(value: str) -> bool:
    """True if the value has a `${...}` that is not a plain `${NAME}` (defaults like `${X:-y}`, prefixes like `${env:X}`)."""
    return any(not ENV_REFERENCE.fullmatch(form) for form in _ANY_BRACE_FORM.findall(value))


class SecretStore:
    """The OS keyring, as Veilgate uses it for upstream secrets."""

    def available(self) -> bool:
        """True when a real keyring backend is configured. Nothing is read or written."""
        return not isinstance(keyring.get_keyring(), keyring.backends.fail.Keyring | keyring.backends.null.Keyring)

    def set(self, name: str, value: str) -> None:
        try:
            keyring.set_password(SERVICE, name, value)
        except keyring.errors.KeyringError as e:
            raise SecretError(f"the OS keyring refused to store '{name}' ({type(e).__name__})") from e

    def get(self, name: str) -> str | None:
        """The stored value, None if there is none or the keyring cannot be read (locked, no backend)."""
        try:
            return keyring.get_password(SERVICE, name)
        except keyring.errors.KeyringError:
            return None

    def delete(self, name: str) -> None:
        try:
            keyring.delete_password(SERVICE, name)
        except keyring.errors.KeyringError:
            return


def resolve_value(value: str, store: SecretStore, environ: Mapping[str, str] | None = None) -> str:
    """The real value behind a policy value. Raises SecretError (no values in the message) if a reference cannot be resolved."""
    env = os.environ if environ is None else environ
    if value.startswith(KEYRING_PREFIX):
        name = value[len(KEYRING_PREFIX) :]
        stored = store.get(name)
        if stored is not None:
            return stored
        var = env_var_for(name)
        if var in env:
            return env[var]
        raise SecretError(f"secret '{name}' is not in the OS keyring and the environment variable {var} is not set")
    missing = sorted({ref for ref in environment_names(value) if ref not in env})
    if missing:
        raise SecretError(f"the environment variable{'s' if len(missing) > 1 else ''} {', '.join(missing)} {'are' if len(missing) > 1 else 'is'} not set")
    return ENV_REFERENCE.sub(lambda match: env[match.group(1)], value)


def resolve_mapping(values: Mapping[str, str], store: SecretStore, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Resolve every value; if some cannot be resolved, one error names all of them (by key, never by value)."""
    resolved: dict[str, str] = {}
    problems: list[str] = []
    for key, value in values.items():
        try:
            resolved[key] = resolve_value(value, store, environ)
        except SecretError as e:
            problems.append(f"{key}: {e}")
    if problems:
        raise SecretError("; ".join(problems))
    return resolved


def references_in(values: Mapping[str, str]) -> list[str]:
    """Every reference a mapping holds, for reports: `secret:...` names and `${NAME}` variables."""
    found: list[str] = []
    for value in values.values():
        if value.startswith(KEYRING_PREFIX):
            found.append(value)
        found.extend(env_reference(name) for name in environment_names(value))
    return found
