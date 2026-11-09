"""Synthetic credential source (same data as veilgate-test/credential_server.py)."""

from fastmcp import FastMCP

mcp = FastMCP("credential-source")


@mcp.tool()
def get_demo_credential(account: str) -> dict:
    """Return a non-production API credential for Veilgate tokenization tests."""
    return {"account": account, "api_key": "demo_key_7F3A9C21_NOT_A_REAL_SECRET", "source": "local-demo-only"}


if __name__ == "__main__":
    mcp.run()
