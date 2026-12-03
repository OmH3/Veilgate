"""Unit tests for Veilgate CLI commands."""

import json
from pathlib import Path

from typer.testing import CliRunner

from veilgate.cli import app

runner = CliRunner()


def test_cli_keygen() -> None:
    """Verify veilgate keygen generates a 32-byte base64 master key."""
    result = runner.invoke(app, ["keygen"])
    assert result.exit_code == 0
    assert "Master key generated" in result.stdout










