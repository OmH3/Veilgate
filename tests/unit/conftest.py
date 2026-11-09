"""Unit-test defaults.

`veilgate adopt` prepares and verifies its launcher by running it, which can take minutes (a first uvx launch) and needs an installed
build that matches the source. The unit tests exercise adoption itself, so they skip that step; the tests that cover the launcher turn it
back on (see test_launcher.py).

`veilgate adopt` also stores secret values in the OS keyring. No test may touch the real one: every test gets an in-memory keyring and the
original is put back afterwards (see test_secrets.py for the tests that cover storing and resolving).
"""

from collections.abc import Iterator

import keyring
import pytest
from _helpers.memory_keyring import MemoryKeyring


@pytest.fixture(autouse=True)
def skip_the_launcher_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VEILGATE_ADOPT_NO_PRIME", "1")


@pytest.fixture(autouse=True)
def in_memory_keyring() -> Iterator[MemoryKeyring]:
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    yield backend
    keyring.set_keyring(previous)
