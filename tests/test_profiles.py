from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from secure_suite.auth.authentication import AuthService, AuthenticationError
from secure_suite.keys.profiles import current_key_id, profile, register_account, rotate_key
from secure_suite.crypto.public_key import fingerprint


class ProfileTests(unittest.TestCase):
    def setUp(self):
        working = TemporaryDirectory()
        self.addCleanup(working.cleanup)
        self.root = Path(working.name)
        self.service = AuthService(self.root / "directory.sqlite3")
        self.vault = profile(self.root, "alice")

    def test_invalid_name_and_reused_passphrase_create_no_key(self):
        for name in ("../bob", "a/b", "a|b", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                profile(self.root, name)
        with self.assertRaises(ValueError):
            register_account(self.service, self.vault, "alice", "same secret", "same secret")
        self.assertEqual(list(self.root.rglob("*.vault")), [])

    def test_failed_rotation_preserves_registered_key_and_leaves_no_orphan(self):
        key_id = register_account(self.service, self.vault, "alice", "login secret", "vault secret")
        token = self.service.login("alice", "login secret")
        with self.assertRaises(AuthenticationError):
            rotate_key(self.service, self.vault, token, "incorrect", "replacement phrase")
        self.assertEqual(current_key_id(self.service, token), key_id)
        self.assertEqual([f.stem for f in self.root.rglob("*.vault")], [key_id])
        reopened = profile(self.root, "alice")
        self.assertEqual(fingerprint(reopened.unlock(key_id, "vault secret")), key_id)
