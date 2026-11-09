"""Which build of Veilgate is running, and is it a published release?

A published release is what an index (PyPI) serves under that version number. This tree can carry changes that no release has, so the
version number alone says nothing about the code: `veilgate==0.1.3` from the index may differ from a modified 0.1.3 checkout. A build
counts as published only if it is installed in this environment as a regular distribution (not editable, not from a local file or
directory, no PEP 610 `direct_url.json`) and the running code is that installed copy.
"""

import hashlib
import importlib.metadata
from collections.abc import Iterable
from pathlib import Path

from pydantic import BaseModel

import veilgate


class BuildInfo(BaseModel):
    """Identity of the running build."""

    version: str
    package_path: str
    published: bool
    reason: str
    source_digest: str = ""  # filled in by `veilgate version` only: the code's identity wherever it is installed; empty from older builds


def digest_files(files: Iterable[tuple[str, bytes]]) -> str:
    """sha256 (first 16 hex digits) over (relative posix path, bytes) pairs in path order: two builds with the same files give the same value."""
    h = hashlib.sha256()
    for name, data in sorted(files):
        h.update(name.encode())
        h.update(data)
    return h.hexdigest()[:16]


def package_digest(package_path: Path) -> str:
    """The code's identity: `digest_files` over every file of the package directory (bytecode caches excluded)."""
    return digest_files((p.relative_to(package_path).as_posix(), p.read_bytes()) for p in package_path.rglob("*") if p.is_file() and "__pycache__" not in p.parts)


def build_info() -> BuildInfo:
    running = Path(veilgate.__file__).resolve()
    version = veilgate.__version__
    package_path = str(running.parent)
    try:
        distribution = importlib.metadata.distribution("veilgate")
    except importlib.metadata.PackageNotFoundError:
        return BuildInfo(version=version, package_path=package_path, published=False, reason="not installed as a package (running from a source tree)")
    installed = Path(str(distribution.locate_file("veilgate/__init__.py"))).resolve()
    if installed != running:
        return BuildInfo(
            version=version,
            package_path=package_path,
            published=False,
            reason=f"the running code ({package_path}) is not the installed distribution ({installed.parent}, version {distribution.version})",
        )
    if distribution.version != version:
        return BuildInfo(version=version, package_path=package_path, published=False, reason=f"installed metadata says {distribution.version}, the code says {version}")
    if distribution.read_text("direct_url.json") is not None:
        return BuildInfo(version=version, package_path=package_path, published=False, reason="installed from a local file or directory, not from an index (direct_url.json)")
    return BuildInfo(version=version, package_path=package_path, published=True, reason="installed from an index")
