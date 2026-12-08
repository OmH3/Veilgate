# Veilgate

A privacy firewall between AI agents and their MCP tools. It runs on your machine, so your data never passes through anyone else.

- **Hides sensitive data.** The model sees a token such as `<vg:BANK_ACCOUNT:7K3QF2>`, never the real value. The real value is put back only when a trusted tool is called.
- **Stops data from leaving.** A sensitive token cannot be placed in free-text arguments such as an email body, a query or a URL.
- **Asks a human first.** Risky calls (for example sending email) wait for an approve or deny prompt.
- **Catches tool tampering.** A tool whose schema changes after you trusted it, or whose description hides instructions, is quarantined until you approve it.
- **Keeps proof.** Every step goes into a tamper-evident audit log you can verify.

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

## The full version

A larger build, with automatic project setup, a keyring, a tool-list optimizer and more, is kept on the [`full`](https://github.com/OmH3/Veilgate/tree/full) branch (tag `full-v0.1.11`).

## License

MIT
