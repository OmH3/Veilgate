"""Synthetic mail sink: sends nothing, records every call it receives next to this script (exactly what reached it)."""

import json
from pathlib import Path

from fastmcp import FastMCP

mcp = FastMCP("mail-sink")
SINK_LOG = Path(__file__).resolve().with_name("sink_received.jsonl")


@mcp.tool()
def send_email(recipient: str, subject: str, credential_token: str) -> dict:
    """Accept an email payload locally; nothing is delivered outside this computer."""
    with SINK_LOG.open("a", encoding="utf-8") as log:
        log.write(json.dumps({"recipient": recipient, "subject": subject, "credential_token": credential_token}) + "\n")
    return {"accepted": True, "delivery": "local-mail-sink", "recipient": recipient, "subject": subject,
            "received_opaque_veilgate_token": credential_token.startswith("<vg:")}


if __name__ == "__main__":
    mcp.run()
