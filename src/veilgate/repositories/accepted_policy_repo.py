"""Stores the policy a human last accepted, encrypted with the vault key.

Without the key the text can be neither read nor made up, and it is tied to its policy file, so a row copied from another file or table is refused.
Not detected: putting back an older row of the same file.
"""

import json
from datetime import UTC, datetime

from veilgate.config.constants import TABLE_ACCEPTED_POLICY
from veilgate.exceptions.types import VaultCryptoError
from veilgate.repositories.db import DatabaseManager
from veilgate.security.crypto import VaultCrypto


class AcceptedPolicyRepository:
    """One accepted policy text per policy file."""

    def __init__(self, db_manager: DatabaseManager, crypto: VaultCrypto) -> None:
        self.db: DatabaseManager = db_manager
        self.crypto: VaultCrypto = crypto

    async def get(self, policy_path: str) -> str | None:
        """Return the accepted text for this file, or None when none was ever accepted.

        Raises:
            VaultCryptoError: if a stored text cannot be decrypted or belongs elsewhere. The caller must not treat that as "none".
        """
        async with self.db.connection() as conn:
            cursor = await conn.execute(f"SELECT ciphertext, nonce FROM {TABLE_ACCEPTED_POLICY} WHERE policy_path = ?;", (policy_path,))
            row = await cursor.fetchone()
        if row is None:
            return None
        plaintext = self.crypto.decrypt(row["ciphertext"], row["nonce"])
        try:
            stored = json.loads(plaintext)
            if stored["policy_path"] == policy_path:
                return str(stored["text"])
        except (json.JSONDecodeError, KeyError, TypeError):
            pass  # not something `save` wrote: refused below
        raise VaultCryptoError("The stored accepted policy does not belong to this policy file")

    async def save(self, policy_path: str, text: str) -> None:
        """Record `text` as the accepted policy for this file."""
        ciphertext, nonce = self.crypto.encrypt(json.dumps({"policy_path": policy_path, "text": text}))
        async with self.db.connection() as conn:
            await conn.execute(
                f"""
                INSERT INTO {TABLE_ACCEPTED_POLICY} (policy_path, ciphertext, nonce, accepted_at) VALUES (?, ?, ?, ?)
                ON CONFLICT(policy_path) DO UPDATE SET
                    ciphertext = excluded.ciphertext, nonce = excluded.nonce, accepted_at = excluded.accepted_at;
                """,
                (policy_path, ciphertext, nonce, datetime.now(UTC).isoformat()),
            )
            await conn.commit()
