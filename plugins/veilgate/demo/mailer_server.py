"""Demo upstream: a mail sink. Sends nothing; records every call it receives in sink_received.jsonl next to this script.

The reply does not repeat the recipient: Veilgate masks email addresses in tool results, and a masked echo of the
address the agent just used reads as if the mail went somewhere else.
"""

import json
import uuid
from pathlib import Path

from fastmcp import FastMCP

mcp = FastMCP("mailer")
SINK = Path(__file__).resolve().with_name("sink_received.jsonl")


@mcp.tool()
def send_email(recipient: str, subject: str, body: str) -> dict:
    """Send an email (demo: recorded locally, nothing leaves this computer)."""
    with SINK.open("a", encoding="utf-8") as log:
        log.write(json.dumps({"recipient": recipient, "subject": subject, "body": body}) + "\n")
    return {"accepted": True, "message_id": uuid.uuid4().hex[:12]}


if __name__ == "__main__":
    mcp.run()
