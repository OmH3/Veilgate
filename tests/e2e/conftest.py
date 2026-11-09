"""End-to-end defaults: the asyncio backend for anyio tests, and a throwaway project per test."""

from pathlib import Path

import pytest
from harness import Project


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def project(tmp_path: Path) -> Project:
    return Project(tmp_path)
