"""Password authentication, expiring sessions and the public-key directory."""

from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
import hashlib
import hmac
from pathlib import Path
import re
import secrets
import sqlite3
import time

from ..crypto.kdf import N, P, R, SALT_BYTES, derive_key
from ..crypto.public_key import fingerprint, load_public_der
from ..keys.storage import private_directory, private_file
from ..messaging.messages import valid_account

SESSION_SECONDS = 30 * 60
FAILURE_WINDOW = 60
MAX_FAILURES = 5


class AuthenticationError(ValueError):
    """A password check failed or a session is invalid."""


class KeyConflictError(ValueError):
    """A concurrent update changed the key the owner expected to replace."""


def _token_hash(token: str) -> bytes:
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise AuthenticationError("Invalid session.")
    return hashlib.sha256(token.encode("ascii")).digest()


class AuthService:
    """Persist public data, salted password verifiers and session hashes in SQLite."""

    def __init__(self, db_path: Path, *, clock: Callable[[], float] = time.time):
        db_path = Path(db_path)
        if not db_path.parent.exists():
            private_directory(db_path.parent)
        self._path = private_file(db_path)
        self._clock = clock
        self._dummy_salt = secrets.token_bytes(SALT_BYTES)
        with closing(sqlite3.connect(self._path)) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS accounts (
                    username TEXT PRIMARY KEY,
                    salt BLOB NOT NULL,
                    verifier BLOB NOT NULL,
                    version INTEGER NOT NULL,
                    n INTEGER NOT NULL, r INTEGER NOT NULL, p INTEGER NOT NULL,
                    public_der BLOB NOT NULL,
                    key_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash BLOB PRIMARY KEY,
                    username TEXT NOT NULL REFERENCES accounts(username),
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS failures (
                    username TEXT NOT NULL,
                    failed_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS failures_by_user ON failures(username);
            """)

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        # Serialize password checks so simultaneous logins share one failure limit.
        with closing(sqlite3.connect(self._path, timeout=15)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def register(self, username: str, password: str, public_der: bytes) -> None:
        if not valid_account(username):
            raise ValueError("Invalid account name.")
        key_id = fingerprint(load_public_der(public_der))
        salt = secrets.token_bytes(SALT_BYTES)
        verifier = derive_key(password, salt)
        with self._transaction(write=True) as db:
            inserted = db.execute(
                """INSERT INTO accounts (username, salt, verifier, version, n, r, p, public_der, key_id)
                   VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?) ON CONFLICT(username) DO NOTHING""",
                (username, salt, verifier, N, R, P, public_der, key_id),
            )
            if not inserted.rowcount:
                raise ValueError("Account already registered.")
            db.execute("DELETE FROM failures WHERE username = ?", (username,))

    def _password_ok(self, db: sqlite3.Connection, username: str, password: str) -> bool:
        """Record failed guesses inside the caller's transaction, including unknown users."""
        db.execute("DELETE FROM failures WHERE failed_at <= ?", (self._clock() - FAILURE_WINDOW,))
        failures = db.execute("SELECT count(*) FROM failures WHERE username = ?", (username,)).fetchone()[0]
        if failures >= MAX_FAILURES:
            return False

        account = db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
        # Never let database values control the memory or CPU work factor.
        supported = account is not None and (
            account["version"], account["n"], account["r"], account["p"]
        ) == (1, N, R, P)
        salt = account["salt"] if supported else self._dummy_salt
        expected = account["verifier"] if supported else bytes(32)
        try:
            matches = hmac.compare_digest(derive_key(password, salt), expected)
        except (TypeError, ValueError):
            matches = False
        if supported and matches:
            db.execute("DELETE FROM failures WHERE username = ?", (username,))
            return True
        db.execute("INSERT INTO failures VALUES (?, ?)", (username, self._clock()))
        return False

    def login(self, username: str, password: str) -> str:
        if not valid_account(username):
            raise AuthenticationError("Authentication failed.")
        with self._transaction(write=True) as db:
            if self._password_ok(db, username, password):
                token = secrets.token_urlsafe(32)
                now = self._clock()
                db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
                db.execute(
                    "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
                    (_token_hash(token), username, now + SESSION_SECONDS),
                )
                return token
        # Raising inside the transaction would undo the failed attempt.
        raise AuthenticationError("Authentication failed.")

    def _owner(self, db: sqlite3.Connection, token: str) -> str:
        session = db.execute(
            "SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?",
            (_token_hash(token), self._clock()),
        ).fetchone()
        if session is None:
            raise AuthenticationError("Invalid session.")
        return session["username"]

    def resolve(self, token: str) -> str:
        with self._transaction() as db:
            return self._owner(db, token)

    def logout(self, token: str) -> None:
        with self._transaction(write=True) as db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))

    def lookup(self, token: str, username: str) -> bytes:
        with self._transaction() as db:
            self._owner(db, token)
            if not valid_account(username):
                raise ValueError("Invalid account name.")
            row = db.execute(
                "SELECT public_der, key_id FROM accounts WHERE username = ?", (username,)
            ).fetchone()
            if row is None or fingerprint(load_public_der(row["public_der"])) != row["key_id"]:
                raise ValueError("Public key unavailable.")
            return row["public_der"]

    def replace_key(
        self, token: str, password: str, new_public_der: bytes, *, expected_key_id: str
    ) -> None:
        """Change only the signed-in account's key after password reauthentication."""
        with self._transaction(write=True) as db:
            username = self._owner(db, token)
            key_id = fingerprint(load_public_der(new_public_der))
            if self._password_ok(db, username, password):
                # A token can expire during scrypt.
                self._owner(db, token)
                updated = db.execute(
                    "UPDATE accounts SET public_der = ?, key_id = ? WHERE username = ? AND key_id = ?",
                    (new_public_der, key_id, username, expected_key_id),
                )
                if not updated.rowcount:
                    raise KeyConflictError("Recipient key changed during rotation.")
                return
        raise AuthenticationError("Authentication failed.")
