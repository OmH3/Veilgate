"""How a client's MCP server entry maps to an upstream (stdio, http or sse), and which entries cannot be carried over.

An entry is carried over only if every setting in it is one the policy can hold. Anything else (authentication headers, OAuth, a
working directory, ...) would be dropped silently, and the server would stop working or stay reachable around the gateway, so such
an entry is reported as unsupported. Reasons name keys and never print values.

Checked against the clients' own documentation on 2026-11-01 (see the development evidence (kept outside this repository):
- Claude Code `.mcp.json`: `type` is `http` (alias `streamable-http`), `sse` (deprecated), `ws`, `sdk` or `stdio`; an entry with a `url`
  and no `type` is a configuration error there; `${VAR}` / `${VAR:-default}` are expanded in `command`, `args`, `env`, `url`, `headers`.
- Since W7, `headers` (remote) and `${NAME}` references in `env` and `headers` are carried: their values are held in the OS keyring or kept as
  environment references, never written to the policy in plaintext. `headersHelper`, `oauth`, `auth` and other credential keys stay unsupported.
- Cursor `mcp.json`: stdio uses `command`/`args`/`env`/`envFile`; remote entries use `url`/`headers`/`auth`; no `type` is documented for
  remote entries and how SSE or streamable HTTP is chosen is not documented; `${env:NAME}`, `${workspaceFolder}`, ... are interpolated.
- Claude Desktop `claude_desktop_config.json`: only `command`, `args`, `env` are documented; remote servers are added as connectors.
So the transport of a url entry is never guessed: it comes from `type`, or from an explicit choice made by the caller.
"""

import re
from urllib.parse import parse_qsl, urlsplit

from veilgate.upstream_secrets import has_unsupported_reference_form

STDIO_KEYS = frozenset({"type", "command", "args", "env"})
REMOTE_KEYS = frozenset({"type", "url", "headers"})
AUTH_WORDS = ("auth", "token", "secret", "password", "header", "credential", "bearer", "apikey", "api_key", "api-key", "oauth")
REMOTE_TYPES = {"http": "http", "streamable-http": "http", "sse": "sse"}
SECRET_QUERY_NAME = re.compile(
    r"token|key|secret|pass|pwd|auth|sig|cred|bearer|session|jwt|otp|code|ticket|hmac|access|private|cookie|^k$|^sid$", re.IGNORECASE
)
_SECRET_PREFIX = re.compile(r"^(sk[-_]|pk[-_]|rk[-_]|ghp_|gho_|ghu_|ghs_|github_pat_|xox[abprs]-|akia|ya29\.|eyj|glpat-|bearer)", re.IGNORECASE)
_WORDLIKE = re.compile(r"^[A-Za-z0-9_\-=.~%]+$")


def looks_like_secret(value: str) -> bool:
    """A heuristic for a credential-shaped string: a known token prefix, or 20+ characters mixing letters and digits."""
    if _SECRET_PREFIX.match(value):
        return True
    return len(value) >= 20 and bool(_WORDLIKE.match(value)) and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def declared_transport(definition: dict[str, object]) -> str | None:
    """`http` or `sse` as declared by `type` (exact, documented spellings only), else None."""
    declared = definition.get("type")
    return REMOTE_TYPES.get(declared) if isinstance(declared, str) else None


def _url_problem(url: object) -> str | None:
    if not isinstance(url, str) or not url.strip():
        return "has an empty url"
    if "${" in url:
        return "uses environment-variable expansion in its url, which the gateway does not perform"
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "has a url that cannot be parsed"
    if parts.scheme not in ("http", "https") or not host:
        return "has a url that is not a plain http(s) url"
    if parts.username is not None or parts.password is not None:
        return "has credentials in its url, which cannot be carried over yet"
    if parts.fragment:
        return "has a fragment in its url, which may carry a credential and has no meaning for an MCP server"
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    secret_names = sorted({name for name, value in pairs if SECRET_QUERY_NAME.search(name) or looks_like_secret(value)})
    if secret_names:
        return f"has what may be credentials in its url query ({', '.join(secret_names)}), which cannot be carried over yet"
    if any(looks_like_secret(segment) for segment in parts.path.split("/") if segment):
        return "has a url path segment that looks like a credential, which cannot be carried over yet"
    return None


def _headers_problem(headers: object) -> str | None:
    """Headers are carried (their values are held in the keyring or as ${NAME} references); anything but a string mapping is not."""
    if not isinstance(headers, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
        return "has headers that are not a mapping of strings"
    if any(has_unsupported_reference_form(v) for v in headers.values()):
        return "uses a ${...} form other than ${NAME} in its headers (defaults such as ${X:-y} and prefixes such as ${env:X} are not supported)"
    return None


def unsupported_reason(definition: object, transport: str | None = None) -> str | None:
    """None when the entry can be migrated as it is, else why not (a phrase that follows the server's name).

    `transport` is the caller's explicit choice (`http` or `sse`) for a url entry that has no `type`.
    """
    if not isinstance(definition, dict):
        return "is not an object"
    has_command, has_url = "command" in definition, "url" in definition
    if has_command and has_url:
        return "has both a command and a url"
    if not has_command and not has_url:
        return "has neither a command nor a url"
    declared = definition.get("type")
    if declared is not None and not (isinstance(declared, str) and (declared == "stdio" or declared in REMOTE_TYPES)):
        return f"has transport type '{str(declared)[:40]}', which is not supported (only stdio, http, sse)"
    if declared == "stdio" and has_url:
        return "has type stdio but a url"
    if declared in REMOTE_TYPES and has_command:
        return f"has type {declared} but a command"
    if transport is not None and has_command:
        return "was given a transport choice, but it is a command (stdio) server"

    extra = sorted(set(definition) - (STDIO_KEYS if has_command else REMOTE_KEYS))
    if extra:
        auth = [key for key in extra if any(word in key.lower() for word in AUTH_WORDS)]
        if auth:
            return f"carries authentication or credentials ({', '.join(auth)}), which cannot be carried over yet"
        return f"has settings that are not carried over ({', '.join(extra)})"

    if has_url:
        problem = _url_problem(definition["url"]) or _headers_problem(definition.get("headers", {}))
        if problem is not None:
            return problem
        explicit = declared_transport(definition)
        if explicit is None and transport is None:
            return "has a url but no \"type\": the transport is not guessed; add \"type\": \"http\" or \"sse\" to the entry, or pass --transport NAME=http|sse"
        if explicit is not None and transport is not None and explicit != transport:
            return f"has type {declared} but --transport says {transport}"
        return None
    command, args, env = definition["command"], definition.get("args", []), definition.get("env", {})
    if not isinstance(command, str) or not command.strip():
        return "has an empty command"
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return "has args that are not a list of strings"
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        return "has an env that is not a mapping of strings"
    if "${" in command or any("${" in a for a in args):
        return "uses variable expansion (${...}) in its command or args, which the gateway does not perform"
    if any(has_unsupported_reference_form(v) for v in env.values()):
        return "uses a ${...} form other than ${NAME} in its env (defaults such as ${X:-y} and prefixes such as ${env:X} are not supported)"
    return None


def upstream_fields(definition: dict[str, object], transport: str | None = None) -> dict[str, object]:
    """The policy fields (without id) for a supported entry. A url entry's transport is `type`, else the explicit `transport`."""
    if "url" in definition:
        fields: dict[str, object] = {"transport": declared_transport(definition) or transport, "url": definition["url"]}
        if definition.get("headers"):
            fields["headers"] = definition["headers"]
        return fields
    fields = {
        "transport": "stdio",
        "command": definition["command"],
        "args": definition.get("args", []),
    }
    if "env" in definition:
        fields["env"] = definition["env"]
    return fields
