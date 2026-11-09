"""Test-suite defaults.

Approval decisions are signed with a per-install key (veilgate.approval_auth). Building a gateway or an ApprovalService loads that key and
creates it when missing, so no test may reach the real OS keyring or the real key file: every test gets a key file in its own temporary
folder and a keyring stub that holds nothing and refuses writes (tests of the keyring path put the real `keyring` module back).
"""

import os
from pathlib import Path

import pytest

from veilgate import approval_auth

SRC = str(Path(__file__).resolve().parents[1] / "src")


def pytest_configure() -> None:
    """Child processes the tests start (`veilgate run`, `python -m veilgate...`) must import THIS checkout, not an older installed copy, so a fresh checkout
    needs no install: `pythonpath` in pyproject.toml covers the pytest process, this covers its children."""
    parts = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p and Path(p).resolve() != Path(SRC).resolve()]
    os.environ["PYTHONPATH"] = os.pathsep.join([SRC, *parts])


class NoKeyring:
    """Stands in for the `keyring` module: nothing stored, nothing storable."""

    @staticmethod
    def get_password(service: str, username: str) -> None:  # noqa: ARG004
        return None

    @staticmethod
    def set_password(service: str, username: str, password: str) -> None:  # noqa: ARG004
        raise RuntimeError("no keyring in tests")


@pytest.fixture(autouse=True)
def isolated_approval_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(approval_auth.KEY_FILE_ENV, str(tmp_path / "approval-key" / "approval.key"))
    monkeypatch.setattr(approval_auth, "keyring", NoKeyring)
