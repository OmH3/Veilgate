"""Synthetic server whose tool reports whether an environment variable reached this process."""

import os

from fastmcp import FastMCP

mcp = FastMCP("env-probe")


@mcp.tool()
def read_env(name: str) -> dict:
    """Return the value of an environment variable of this server process, or '<unset>'."""
    return {"name": name, "value": os.environ.get(name, "<unset>")}


if __name__ == "__main__":
    mcp.run()
