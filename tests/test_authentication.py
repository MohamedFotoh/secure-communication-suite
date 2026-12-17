from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from secure_suite.auth.authentication import AuthenticationError, AuthService, KeyConflictError
from secure_suite.crypto.kdf import derive_key
from secure_suite.crypto.public_key import fingerprint, generate_keypair


class AuthenticationTests(unittest.TestCase):
    password = "distinctive account password 🔑"

    @classmethod
    def setUpClass(cls):
        cls.initial = generate_keypair()
        cls.public_der = cls.initial.public_key().export_key(format="DER")
        cls.initial_id = fingerprint(cls.initial)
        cls.other_der = generate_keypair().public_key().export_key(format="DER")

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db_path = Path(folder.name) / "accounts.sqlite3"
        self.now = 10_000.0
        self.service = self.reopen()

    def reopen(self):
        return AuthService(self.db_path, clock=lambda: self.now)

    def register_and_login(self):
        self.service.register("alice", self.password, self.public_der)
        return self.service.login("alice", self.password)

    def test_credentials_and_tokens_are_hashed_and_salted_on_disk(self):
        token = self.register_and_login()
        self.service.register("bob", self.password, self.other_der)
        with closing(sqlite3.connect(self.db_path)) as db:
            rows = db.execute("SELECT salt, verifier, version, n, r, p FROM accounts").fetchall()
            token_hash, expires = db.execute("SELECT token_hash, expires_at FROM sessions").fetchone()
        self.assertNotEqual(rows[0][0], rows[1][0])
        self.assertNotEqual(rows[0][1], rows[1][1])
        for salt, verifier, version, n, r, p in rows:
            self.assertEqual((len(salt), len(verifier), version, n, r, p), (16, 32, 1, 2**17, 8, 1))
        self.assertEqual(token_hash, hashlib.sha256(token.encode("ascii")).digest())
        self.assertEqual(expires, self.now + 1800)
        data = self.db_path.read_bytes()
        for secret in (self.password.encode(), token.encode(), self.initial.export_key(format="DER")):
            self.assertNotIn(secret, data)
        if os.name == "posix":
            self.assertEqual(self.db_path.stat().st_mode & 0o777, 0o600)

    def test_reject_invalid_or_duplicate_registration_and_private_key_upload(self):
        for name, password, der in (
            ("a|b", self.password, self.public_der),
            ("alice", "", self.public_der),
            ("alice", "🙂" * 257, self.public_der),
            ("alice", self.password, self.initial.export_key(format="DER")),
            ("alice", self.password, self.initial.public_key().export_key(format="PEM")),
            ("alice", self.password, self.public_der + b"trailing"),
        ):
            with self.subTest(name=name, key_size=len(der)), self.assertRaises(ValueError):
                self.service.register(name, password, der)
        token = self.register_and_login()
        with self.assertRaises(ValueError):
            self.service.register("alice", "new password", self.other_der)
        self.assertEqual(self.service.lookup(token, "alice"), self.public_der)

    def test_unknown_and_wrong_password_run_scrypt_and_fail_identically(self):
        self.service.register("alice", self.password, self.public_der)
        messages = []
        with patch("secure_suite.auth.authentication.derive_key", wraps=derive_key) as derive:
            for name in ("alice", "unknown"):
                with self.assertRaises(AuthenticationError) as failure:
                    self.service.login(name, "wrong password")
                messages.append(str(failure.exception))
            self.assertEqual(derive.call_count, 2)
        self.assertEqual(messages[0], messages[1])

    def test_absolute_expiry_and_logout_survive_restart(self):
        first = self.register_and_login()
        second = self.service.login("alice", self.password)
        self.assertNotEqual(first, second)
        self.reopen().logout(first)
        self.service.logout(first)
        for invalid in (first, "", "A" * 43, None):
            with self.subTest(token_type=type(invalid)), self.assertRaises(AuthenticationError):
                self.service.resolve(invalid)
        self.now += 1799
        self.assertEqual(self.reopen().resolve(second), "alice")
        self.now += 1
        with self.assertRaises(AuthenticationError):
            self.service.lookup(second, "alice")
        with self.assertRaises(AuthenticationError):
            self.service.replace_key(second, self.password, self.other_der, expected_key_id=self.initial_id)

    def test_failed_login_and_rotation_share_a_durable_limit(self):
        token = self.register_and_login()
        with self.assertRaises(AuthenticationError):
            self.service.replace_key(token, "bad", self.other_der, expected_key_id=self.initial_id)
        for _ in range(4):
            with self.assertRaises(AuthenticationError):
                self.service.login("alice", "wrong")
        with self.assertRaises(AuthenticationError):
            self.reopen().login("alice", self.password)
        with self.assertRaises(AuthenticationError):
            self.reopen().replace_key(token, self.password, self.other_der, expected_key_id=self.initial_id)
        self.assertEqual(self.service.lookup(token, "alice"), self.public_der)
        self.now += 60
        self.assertEqual(self.service.resolve(self.service.login("alice", self.password)), "alice")

    def test_new_registration_resets_failures_before_account_creation(self):
        for _ in range(5):
            with self.assertRaises(AuthenticationError):
                self.service.login("alice", "wrong")
        self.assertEqual(self.service.resolve(self.register_and_login()), "alice")

    def test_lookup_requires_session_and_rotation_targets_session_owner_only(self):
        token = self.register_and_login()
        self.service.register("bob", "bob password", self.other_der)
        with self.assertRaises(AuthenticationError):
            self.service.lookup("expired", "alice")
        self.assertEqual(self.service.lookup(token, "bob"), self.other_der)
        with self.assertRaises(AuthenticationError):
            self.service.replace_key(token, "bob password", self.other_der, expected_key_id=self.initial_id)
        self.assertEqual(self.service.lookup(token, "alice"), self.public_der)
        with self.assertRaises(ValueError):
            self.service.replace_key(
                token, self.password, self.initial.export_key(format="DER"), expected_key_id=self.initial_id
            )
        self.assertEqual(self.service.lookup(token, "alice"), self.public_der)

    def test_expiry_during_reauthentication_cancels_replacement(self):
        token = self.register_and_login()

        def advance_clock(secret, salt):
            result = derive_key(secret, salt)
            self.now += 1800
            return result

        with patch("secure_suite.auth.authentication.derive_key", side_effect=advance_clock):
            with self.assertRaises(AuthenticationError):
                self.service.replace_key(token, self.password, self.other_der, expected_key_id=self.initial_id)
        current = self.service.login("alice", self.password)
        self.assertEqual(self.service.lookup(current, "alice"), self.public_der)

    def test_concurrent_rotation_has_one_winner(self):
        token = self.register_and_login()

        def rotate(service):
            try:
                service.replace_key(token, self.password, self.other_der, expected_key_id=self.initial_id)
            except KeyConflictError:
                return "conflict"
            return "committed"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(rotate, [self.service, self.reopen()]))
        self.assertCountEqual(results, ["committed", "conflict"])
        self.assertEqual(self.reopen().lookup(token, "alice"), self.other_der)

    def test_reject_changed_kdf_profile_and_inconsistent_directory_entry(self):
        token = self.register_and_login()
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE accounts SET n = 1, public_der = ?", (self.other_der,))
        with self.assertRaises(AuthenticationError):
            self.service.login("alice", self.password)
        with self.assertRaises(ValueError):
            self.service.lookup(token, "alice")
