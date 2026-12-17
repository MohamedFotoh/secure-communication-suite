from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from secure_suite.mailbox import Letter, display_text, receive, send
from secure_suite.messages import KeyPinError, seal_message
from secure_suite.profiles import profile, register_account
from secure_suite.public_key import load_public_der
from secure_suite.transport import local_relay


class DeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.client = cls.enterClassContext(local_relay(cls.root / "directory.sqlite3"))
        cls.bob = profile(cls.root, "bob")
        cls.phrase = "test-only-vault-phrase"
        cls.key_id = register_account(cls.client, cls.bob, "bob", "test-login", cls.phrase)
        cls.bob_token = cls.client.login("bob", "test-login")
        cls.der = cls.client.lookup(cls.bob_token, "bob")
        cls.public = load_public_der(cls.der)
        cls.alice = profile(cls.root, "alice")
        register_account(cls.client, cls.alice, "alice", "other-login", "test-only-other-phrase")
        cls.alice_token = cls.client.login("alice", "other-login")
        cls.alice.confirm("bob", cls.der, cls.key_id)

    def test_retry_reuses_original_after_lost_response(self):
        post = self.client.post
        attempts = []

        def lose_first_ack(token, item):
            attempts.append(item)
            result = post(token, item)
            if len(attempts) == 1:
                raise ConnectionResetError("Response lost after commit.")
            return result

        with patch.object(self.client, "post", side_effect=lose_first_ack):
            sent = send(self.client, self.alice_token, self.alice, "bob", "مرحبا")
        self.assertEqual(attempts, [sent, sent])
        self.assertEqual(self.client.inbox(self.bob_token).count(sent), 1)

    def test_no_retry_after_bad_certificate_or_missing_pin(self):
        with patch.object(self.client, "post", side_effect=ssl.SSLCertVerificationError) as post:
            with self.assertRaises(ssl.SSLCertVerificationError):
                send(self.client, self.alice_token, self.alice, "bob", "test")
            post.assert_called_once()
            with self.assertRaises(KeyPinError):
                send(self.client, self.bob_token, self.bob, "alice", "test")
            post.assert_called_once()


if __name__ == "__main__":
    unittest.main()
