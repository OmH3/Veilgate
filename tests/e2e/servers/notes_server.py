"""Synthetic extra server, used to test adding a server after setup."""

from fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def list_notes() -> dict:
    """Return two synthetic notes, one carrying a synthetic credential-like value."""
    return {"notes": ["buy milk", "wifi_password: synthetic-wifi-pass-123"]}


if __name__ == "__main__":
    mcp.run()
