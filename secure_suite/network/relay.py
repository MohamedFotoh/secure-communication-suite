"""Store encrypted messages and acknowledge retries without creating duplicates."""

from collections.abc import Callable
from pathlib import Path
import time

from ..auth.authentication import AuthenticationError, AuthService
from ..messaging.messages import Envelope


class DeliveryConflictError(ValueError):
    """A reused message ID or a changed recipient key prevents delivery."""


class RelayService(AuthService):
    def __init__(self, db_path: Path, *, clock: Callable[[], float] = time.time):
        super().__init__(db_path, clock=clock)
        with self._transaction(write=True) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    sequence INTEGER PRIMARY KEY,
                    sender TEXT NOT NULL REFERENCES accounts(username),
                    message_id TEXT NOT NULL,
                    recipient TEXT NOT NULL REFERENCES accounts(username),
                    envelope TEXT NOT NULL,
                    UNIQUE(sender, message_id)
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS inbox_order ON messages(recipient, sequence)")

    def post(self, token: str, envelope: Envelope) -> bool:
        """Check for a retry before checking the current key, which may have changed."""
        with self._transaction(write=True) as db:
            sender = self._owner(db, token)
            if envelope.sender != sender:
                raise AuthenticationError("Sender does not match session.")
            encoded = envelope.to_json()
            old = db.execute(
                "SELECT envelope FROM messages WHERE sender = ? AND message_id = ?",
                (sender, envelope.message_id),
            ).fetchone()
            if old is not None:
                if old["envelope"] != encoded:
                    raise DeliveryConflictError("Message ID already in use.")
                return False
            current = db.execute(
                "SELECT key_id FROM accounts WHERE username = ?", (envelope.recipient,)
            ).fetchone()
            if current is None or current["key_id"] != envelope.key_id:
                raise DeliveryConflictError("Check the recipient's current fingerprint.")
            db.execute(
                "INSERT INTO messages(sender, message_id, recipient, envelope) VALUES (?, ?, ?, ?)",
                (sender, envelope.message_id, envelope.recipient, encoded),
            )
            return True

    def inbox(self, token: str) -> list[Envelope]:
        """Only the session determines whose mail is returned."""
        with self._transaction() as db:
            recipient = self._owner(db, token)
            rows = db.execute(
                "SELECT envelope FROM messages WHERE recipient = ? ORDER BY sequence", (recipient,)
            )
            return [Envelope.from_json(row["envelope"]) for row in rows]
