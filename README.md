# Veilgate

A privacy firewall between AI agents and their MCP tools. It runs on your machine, so your data never passes through anyone else.

- **Hides sensitive data.** The model sees a token such as `<vg:BANK_ACCOUNT:7K3QF2>`, never the real value. The real value goes back only to a read tool of the server it came from, or of a server you mark `trust: trusted` in `policy.yaml`.
- **Stops data from leaving.** A sensitive token cannot be placed in free-text arguments such as an email body, a query or a URL.
- **Asks a human first.** Risky calls (for example sending email) wait for an approve or deny prompt.
- **Catches tool tampering.** A tool is pinned the first time it is seen. If its description or schema changes later, or its description hides instructions, it is quarantined until you approve it.
- **Guards its own policy.** An edit to `policy.yaml` takes effect only after you accept it in a popup that lists what changed, even across a restart.
- **Keeps proof.** Every step goes into a tamper-evident audit log you can verify.

This describes the source in this repository. The Claude Code plugin still installs 0.2.6, which pins only the tools you approve by hand, applies an edited `policy.yaml` at once, and releases a token to any server's read tool.

## Install the Claude Code plugin

Needs [uv](https://docs.astral.sh/uv/) on your PATH and Claude Code with plugin support.

    claude plugin marketplace add OmH3/Veilgate
    claude plugin install veilgate@veilgate

Then, in a project folder, start `claude` and run:

1. `/veilgate:setup`, which writes a demo `policy.yaml` (a fake invoice database and a fake mailer).
2. `/mcp`, then reconnect `plugin:veilgate:veilgate`.
3. `/veilgate:audit` at any time, to see the audit log and check that nobody has altered it.

The three-minute demo script is in [plugins/veilgate/README.md](plugins/veilgate/README.md).

To update later: `claude plugin marketplace update veilgate`, then `claude plugin update veilgate@veilgate`.

## Use it from the command line

    uv sync --extra dev
    uv run veilgate policy init
    uv run veilgate run --config policy.yaml
    uv run veilgate audit verify
    uv run veilgate catalog approve <server.tool>

Commands: `run`, `keygen`, `policy init`, `audit verify|list|export`, `catalog list|approve`.

Policy rules, in the order they apply: an explicit `allow: false` wins; then the first matching rule in `tools:` (including rules saved by "Allow always"); then `default_tool_allow`.

## Know the limits

- A legitimate update of a server also changes its tools, so they are quarantined until you run `veilgate catalog approve <server.tool>`. A tool you also pinned in `policy.yaml` needs the new fingerprint there too.
- The first `policy.yaml` and the first version of each tool are trusted as they are: there is nothing to compare them with.
- A policy change nobody answers in time, or that you refuse, is not asked about again until you edit the file again or reconnect.
- Veilgate does not stop a program that runs as you with full shell access. It can delete `veilgate.db`, run `veilgate catalog approve` or read the keys. Do not let the agent do these things unattended.

## The full version

A larger build, with automatic project setup, a keyring, a tool-list optimizer and more, is kept at the [`full-v0.1.11`](https://github.com/OmH3/Veilgate/tree/full-v0.1.11) tag.

## License

MIT
