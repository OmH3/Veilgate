"""Test-suite defaults (shared infrastructure). The approval-key isolation fixture arrives with the approvals commit."""

import os
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")


def pytest_configure() -> None:
    """Child processes the tests start must import THIS checkout, not an older installed copy."""
    parts = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p and Path(p).resolve() != Path(SRC).resolve()]
    os.environ["PYTHONPATH"] = os.pathsep.join([SRC, *parts])
