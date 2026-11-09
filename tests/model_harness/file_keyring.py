"""A keyring backend that keeps its entries in a JSON file, for end-to-end tests only.

Several processes (adopt, the gateway, the gateway started by Claude Code) must share one keyring without touching the real operating-system
credential store. Select it with PYTHON_KEYRING_BACKEND=file_keyring.FileKeyring, PYTHONPATH=<this folder> and
VEILGATE_TEST_KEYRING_FILE=<path>. The values are stored in plain text on purpose: it is a test double, not a secret store.
"""

import json
import os
from pathlib import Path

import keyring.backend
import keyring.errors


class FileKeyring(keyring.backend.KeyringBackend):
    priority = 5  # type: ignore[assignment]

    def _path(self) -> Path:
        return Path(os.environ["VEILGATE_TEST_KEYRING_FILE"])

    def _load(self) -> dict[str, str]:
        path = self._path()
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._load().get(f"{service}\n{username}")

    def set_password(self, service: str, username: str, password: str) -> None:
        entries = self._load()
        entries[f"{service}\n{username}"] = password
        self._path().write_text(json.dumps(entries), encoding="utf-8")

    def delete_password(self, service: str, username: str) -> None:
        entries = self._load()
        if f"{service}\n{username}" not in entries:
            raise keyring.errors.PasswordDeleteError(username)
        del entries[f"{service}\n{username}"]
        self._path().write_text(json.dumps(entries), encoding="utf-8")
