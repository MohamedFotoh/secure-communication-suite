from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from secure_suite.messaging.mailbox import Letter, display_text, receive, send
from secure_suite.messaging.messages import KeyPinError, seal_message
from secure_suite.keys.profiles import profile, register_account
from secure_suite.crypto.public_key import load_public_der
from secure_suite.network.transport import local_relay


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

    def test_failed_opens_preserve_unread_and_other_messages_still_open(self):
        first, second = [seal_message(t, "alice", "bob", self.public, self.key_id)
                         for t in ("first", "second")]
        damaged = replace(first, tag=bytes([first.tag[0] ^ 1]) + first.tag[1:])
        with patch.object(self.client, "inbox", return_value=[damaged, second]) as inbox:
            self.assertEqual(receive(self.client, self.bob_token, self.bob, "incorrect"), ([], 2))
            self.assertEqual(receive(self.client, self.bob_token, self.bob, self.phrase),
                             ([Letter("alice", "second")], 1))
            reopened = profile(self.root, "bob")
            inbox.return_value = [first, second]
            self.assertEqual(receive(self.client, self.bob_token, reopened, self.phrase),
                             ([Letter("alice", "first")], 0))
            self.assertEqual(receive(self.client, self.bob_token, reopened, self.phrase), ([], 0))
            self.assertEqual(receive(self.client, self.bob_token, reopened, self.phrase, history=True),
                             ([Letter("alice", "first"), Letter("alice", "second")], 0))

    def test_simultaneous_inbox_reads_display_one_copy(self):
        item = seal_message("new", "alice", "bob", self.public, self.key_id)
        with patch.object(self.client, "inbox", return_value=[item]), ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(receive, self.client, self.bob_token, self.bob, self.phrase)
                    for _ in range(2)]
            self.assertCountEqual([j.result() for j in jobs], [([], 0), ([Letter("alice", "new")], 0)])

    def test_terminal_control_characters_are_escaped(self):
        self.assertEqual(display_text("مرحبا 🔒\x1b[2J\n\u202e"), "مرحبا 🔒" + r"\x1b[2J\n\u202e")


if __name__ == "__main__":
    unittest.main()
