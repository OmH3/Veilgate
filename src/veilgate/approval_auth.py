"""Approval credentials: a per-install key that signs every approval decision.

A decision (approve, always-approve, deny) is only honoured by the gateway when it carries an HMAC-SHA256 signature made with this key. The
signature covers the approval id, session, tool, request time, a hash of the stored request (which holds the argument hash and the expiry),
the decision, who decided, when, and any saved grant, so a signed decision cannot be moved to another request, edited, or applied to a
changed request.

The key lives in the OS keyring (service `veilgate-approvals`). With no usable keyring it lives in a file readable only by the current user
(`VEILGATE_APPROVAL_KEY_FILE`, default next to the vault key). The gateway, the dashboard and the desktop companion all load it the same
way, so no credential is ever copied by hand.

The file is never trusted on its word: a new one is created empty, restricted to the current user (identified by the process's own token, see
security/file_access.py), checked, and only then given the key; an existing one is checked every time it is loaded. A file that is not
restricted correctly is refused, never used and never repaired in place, because whoever it admitted may already have read the key.

Threat boundary: this separates *other users* and *processes without access to the key* from the approval. Any process running as the same
OS user can read the keyring entry or the key file, and so can sign a decision. That is not defended.
"""

import contextlib
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import keyring

from veilgate.security import file_access
from veilgate.security.crypto import FALLBACK_KEY_DIR
from veilgate.utils.logging_utils import setup_logger

logger = setup_logger("veilgate.approval_auth")

KEYRING_SERVICE = "veilgate-approvals"
KEYRING_USER = "decision_key"
KEY_FILE_ENV = "VEILGATE_APPROVAL_KEY_FILE"
KEY_BYTES = 32
SIGNING_CONTEXT = b"veilgate-approval-decision-v1\n"
APPROVING_STATUSES = ("APPROVED", "APPROVED_AND_SAVED")
SIGNED_COLUMNS = ("approval_id", "session_id", "qualified_ref", "requested_at", "summary_json")


class ApprovalAuthError(Exception):
    """The approval key cannot be read or created, so decisions cannot be signed or verified."""


def _key_file() -> Path:
    override = os.environ.get(KEY_FILE_ENV)
    return Path(override) if override else FALLBACK_KEY_DIR / "approval.key"


def _decode(text: str | None) -> bytes | None:
    if not text:
        return None
    try:
        key = bytes.fromhex(text.strip())
    except ValueError:
        return None
    return key if len(key) == KEY_BYTES else None


def _check_file_access(path: Path) -> None:
    """Refuse a key file that is not restricted to the current user."""
    problem = file_access.access_problem(path)
    if problem:
        raise ApprovalAuthError(
            f"The approval key file {path} is not restricted to your account ({problem}), so it was not used. Whoever it admitted may have read the key: "
            "delete the file to have a new key made (requests still waiting are then denied) and check the folder it is in."
        )


def _read_keyring() -> bytes | None:
    try:
        return _decode(keyring.get_password(KEYRING_SERVICE, KEYRING_USER))
    except Exception as e:  # noqa: BLE001 - a missing or locked keyring backend raises backend-specific errors
        logger.debug(f"approval key: keyring not readable ({type(e).__name__})")
        return None


def _read_file() -> bytes | None:
    path = _key_file()
    if not path.exists():
        return None
    _check_file_access(path)  # before the key is read, every time
    try:
        return _decode(path.read_text(encoding="ascii"))
    except OSError:
        return None


def _create_key_file(path: Path, key: bytes) -> None:
    """Create the file empty, restrict it, check it, and only then write the key. A file that cannot be restricted is deleted, never used."""
    with path.open("x", encoding="ascii") as handle:  # FileExistsError and other OSErrors: nothing of ours exists yet, nothing is deleted
        try:
            file_access.restrict_to_current_user(path)
            _check_file_access(path)
            handle.write(key.hex())
        except (OSError, ApprovalAuthError):
            handle.close()
            with contextlib.suppress(OSError):
                path.unlink()
            raise


def load_approval_key() -> bytes:
    """Return the install's approval key: keyring first, then the user-only file; create it when neither holds one.

    Raises:
        ApprovalAuthError: if no key exists and none can be stored anywhere.
    """
    key = _read_keyring() or _read_file()
    if key:
        return key
    new_key = secrets.token_bytes(KEY_BYTES)
    try:
        keyring.set_password(KEYRING_SERVICE, KEYRING_USER, new_key.hex())
        stored = _read_keyring()
        if stored:
            return stored  # another process may have stored a key first: use the one that is there
    except Exception as e:  # noqa: BLE001 - fall back to the file
        logger.debug(f"approval key: keyring not writable ({type(e).__name__})")
    path = _key_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _create_key_file(path, new_key)
        return new_key
    except FileExistsError:
        existing = _read_file()
        if existing:
            return existing
    except OSError as e:
        raise ApprovalAuthError(f"Cannot store the approval key in the keyring or at {path} with access restricted to your account: {type(e).__name__}: {e}") from e
    raise ApprovalAuthError(f"The approval key file {path} exists but does not hold a valid key")


def request_deadline(summary_json: str) -> datetime | None:
    """The expiry the gateway wrote into the request, or None when the stored request has none (older rows)."""
    try:
        expires = json.loads(summary_json).get("expires_at")
        return datetime.fromisoformat(expires).astimezone(UTC) if expires else None
    except (ValueError, AttributeError):
        return None


class DecisionSigner:
    """Signs and verifies approval decisions with the install's approval key."""

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise ApprovalAuthError(f"The approval key must be {KEY_BYTES} bytes")
        self._key: bytes = key

    @classmethod
    def load(cls) -> "DecisionSigner":
        """Load (or create) the install's approval key."""
        return cls(load_approval_key())

    def sign(
        self,
        request: Mapping[str, str | None],
        status: str,
        decided_by: str,
        decided_at: str,
        learned_grant: str | None,
    ) -> str:
        """Sign a decision about one stored request (a row with the columns in SIGNED_COLUMNS)."""
        message = json.dumps(
            {
                "v": 1,
                **{name: request[name] for name in SIGNED_COLUMNS if name != "summary_json"},
                "summary_sha256": hashlib.sha256((request["summary_json"] or "").encode("utf-8")).hexdigest(),
                "status": status,
                "decided_by": decided_by,
                "decided_at": decided_at,
                "learned_grant": learned_grant,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, SIGNING_CONTEXT + message, hashlib.sha256).hexdigest()

    def verify(self, row: Mapping[str, str | None]) -> bool:
        """True when the stored row's decision carries a valid signature for exactly this row."""
        signature = row.get("decision_sig")
        if not signature or not row.get("decided_at") or not row.get("status") or not row.get("decided_by"):
            return False
        expected = self.sign(row, str(row["status"]), str(row["decided_by"]), str(row["decided_at"]), row.get("learned_grant"))
        return hmac.compare_digest(expected, signature)
