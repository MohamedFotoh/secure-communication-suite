from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from secure_suite.authentication import AuthService, AuthenticationError
from secure_suite.profiles import current_key_id, profile, register_account, rotate_key
from secure_suite.public_key import fingerprint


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
