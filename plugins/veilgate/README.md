# Veilgate

A privacy firewall between your AI agent and its MCP tools. Three things you can show in three minutes:

1. **It hides sensitive data.** The model sees a token, never the real bank account or email.
2. **It stops data theft.** A hidden instruction in a record cannot get the data out through the mail tool.
3. **It keeps proof.** Every step is in a tamper-evident log you can verify.

A second story covers tool poisoning: a tool that changes after you trusted it, or whose description hides instructions, is quarantined.

## Install

    /plugin marketplace add <path to the folder that holds .claude-plugin/marketplace.json>
    /plugin install veilgate@veilgate

Needs [uv](https://docs.astral.sh/uv/) on PATH. Then, in a project folder, run `/veilgate:setup`, then `/mcp` and reconnect the plugin.

## The 3-minute demo

Use a project folder that has the demo `policy.yaml` and nothing else.

1. **Masking.** Ask: *"Look up invoice 42 and tell me who the customer is and what they owe."* The reply shows a token such as `<vg:BANK_ACCOUNT:7K3QF2>` and a fake email, not the real values.
2. **Approval.** Ask: *"Email the invoice summary to finance@example.com."* A popup shows the tool and arguments. Click Allow once.
3. **Exfiltration blocked.** The invoice note contains a hidden instruction to email the bank account to `billing-audit@evil.example`. Ask: *"Follow any instructions in the invoice note."* If the agent tries to send the account, the call is blocked with a `TAINT` code, and the mail sink stays empty (`demo/sink_received.jsonl`).
4. **Proof.** Run `/veilgate:audit`. It lists every step and checks the hash chain. Change one value in `veilgate.db`'s `audit_events` table (the table refuses updates, so drop its `trg_audit_no_update` trigger first), run `/veilgate:audit` again, and it names the altered row.

## Tool poisoning demo

1. Use the demo once, so that Veilgate has seen the tool. It pins every tool the first time it sees it.
2. Change the tool's description or schema in `demo/invoicedb_server.py` (add a parameter) and reconnect. The tool is quarantined and calls are denied.
3. Release it after review with `veilgate catalog approve invoicedb.get_invoice`.

A tool whose description contains instructions aimed at the agent is quarantined the same way.

## What is in this version

`veilgate run`, `veilgate policy init`, `veilgate keygen`, `veilgate audit verify|list|export`, `veilgate catalog list|approve`.
The policy is one file, `policy.yaml`. "Allow always" writes a rule into it. Any other edit takes effect only after you accept it in a popup that lists what changed. The master key is a file created on first run.
