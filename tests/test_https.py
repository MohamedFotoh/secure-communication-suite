import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
from http.client import HTTPSConnection
from io import StringIO
import json
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

from secure_suite.auth.authentication import AuthenticationError, KeyConflictError
from secure_suite.messaging.messages import MAX_WIRE_BYTES, MessageError, open_message, seal_message
from secure_suite.crypto.public_key import fingerprint, generate_keypair, load_public_der, unwrap_key
from secure_suite.network.relay import DeliveryConflictError
from secure_suite.network.transport import RelayClient, local_relay


def public_der(private):
    return private.public_key().export_key(format="DER")


class HttpsRelayTests(unittest.TestCase):
    password = "disposable-credential-marker"

    @classmethod
    def setUpClass(cls):
        # Copy the registered accounts for each test to keep changes isolated.
        folder = cls.enterClassContext(TemporaryDirectory())
        cls.seed = Path(folder) / "seed.sqlite3"
        cls.bob_key = generate_keypair()
        cls.tokens = {}
        cls.registration_log = StringIO()
        with redirect_stdout(cls.registration_log), redirect_stderr(cls.registration_log):
            with local_relay(cls.seed) as client:
                for name in ("alice", "bob", "eve"):
                    key = cls.bob_key if name == "bob" else generate_keypair()
                    client.register(name, cls.password, public_der(key))
                    cls.tokens[name] = client.login(name, cls.password)

    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.path = Path(folder) / "relay.sqlite3"
        shutil.copy2(self.seed, self.path)
        self.alice, self.bob, self.eve = (self.tokens[name] for name in ("alice", "bob", "eve"))

    def seal(self, text="Meet at 10"):
        return seal_message(text, "alice", "bob", self.bob_key.public_key(), fingerprint(self.bob_key))

    def request(self, client, method, path, token=None, body=None, **headers):
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if method == "POST":
            headers["Content-Type"] = "application/json"
        with closing(HTTPSConnection(client.host, client.port, context=client.context, timeout=5)) as conn:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()

    def test_verified_tls_13_rejects_wrong_hostname_untrusted_ca_and_downgrade(self):
        with local_relay(self.path) as client:
            address = (client.host, client.port)
            self.assertTrue(client.context.check_hostname)
            self.assertEqual(client.context.verify_mode, ssl.CERT_REQUIRED)
            with socket.create_connection(address, timeout=5) as raw:
                with client.context.wrap_socket(raw, server_hostname=client.host) as tls:
                    self.assertEqual(tls.version(), "TLSv1.3")
            with socket.create_connection(address, timeout=5) as raw:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    client.context.wrap_socket(raw, server_hostname="wrong.invalid")

            untrusted = ssl.create_default_context()
            untrusted.minimum_version = ssl.TLSVersion.TLSv1_3
            with self.assertRaises(ssl.SSLCertVerificationError):
                RelayClient(*address, untrusted).resolve(self.alice)

            older = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            older.maximum_version = ssl.TLSVersion.TLSv1_2
            for ca in client.context.get_ca_certs(binary_form=True):
                older.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(ca))
            with socket.create_connection(address, timeout=5) as raw:
                with self.assertRaises(ssl.SSLError):
                    older.wrap_socket(raw, server_hostname=client.host)
            self.assertEqual(client.resolve(self.alice), "alice")

    def test_round_trip_and_no_cleartext_secrets_in_storage_or_console(self):
        text = "distinctive-confidential-marker مرحبا 🔒"
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(output), local_relay(self.path) as client:
            key = load_public_der(client.lookup(self.alice, "bob"))
            envelope = seal_message(text, "alice", "bob", key, fingerprint(self.bob_key))
            self.assertIs(client.post(self.alice, envelope), True)
            [received] = client.inbox(self.bob)
            self.assertEqual(received, envelope)
            self.assertEqual(open_message(received, "bob", self.bob_key), text)

        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute("SELECT sender, message_id, recipient, envelope FROM messages").fetchall()
        self.assertEqual(rows, [("alice", envelope.message_id, "bob", envelope.to_json())])
        aes_key = unwrap_key(self.bob_key, envelope.wrapped_key)
        secrets = [
            b"distinctive-confidential-marker", self.password.encode(), aes_key,
            base64.b64encode(aes_key), aes_key.hex().encode(),
            self.bob_key.export_key(format="DER"), b"PRIVATE KEY",
            *(token.encode() for token in self.tokens.values()),
        ]
        storage = self.path.read_bytes()
        console = (self.registration_log.getvalue() + output.getvalue()).encode()
        for secret in secrets:
            self.assertFalse(secret in storage, "Secret present in relay database")
            self.assertFalse(secret in console, "Secret present in relay console output")

    def test_forged_sender_and_third_party_inbox(self):
        envelope = self.seal()
        with local_relay(self.path) as client:
            with self.assertRaises(AuthenticationError):
                client.post(self.eve, envelope)
            self.assertEqual(client.inbox(self.bob), [])
            self.assertTrue(client.post(self.alice, envelope))
            with self.assertRaises(AuthenticationError):
                client.post(self.eve, envelope)
            self.assertEqual(client.inbox(self.eve), [])
            self.assertEqual(client.inbox(self.alice), [])
            status, body = self.request(client, "GET", "/inbox?recipient=bob", self.eve)
            self.assertEqual(status, 404)
            self.assertNotIn(envelope.message_id.encode(), body)
            self.assertEqual(client.inbox(self.bob), [envelope])

    def test_bad_password_missing_and_revoked_sessions(self):
        with local_relay(self.path) as client:
            with self.assertRaises(AuthenticationError):
                client.login("alice", "incorrect")
            self.assertEqual(self.request(client, "GET", "/inbox")[0], 401)
            client.logout(self.alice)
            with self.assertRaises(AuthenticationError):
                client.lookup(self.alice, "bob")
            with self.assertRaises(AuthenticationError):
                client.post(self.alice, self.seal())
            with self.assertRaises(AuthenticationError):
                client.inbox(self.alice)
            self.assertEqual(client.inbox(self.bob), [])

    def test_concurrent_retries_commit_once_and_conflicting_id_cannot_overwrite(self):
        envelope = self.seal()
        with local_relay(self.path) as client:
            start = Barrier(4, timeout=10)

            def send(_):
                start.wait()
                return client.post(self.alice, envelope)

            with ThreadPoolExecutor(max_workers=4) as workers:
                results = list(workers.map(send, range(4)))
            self.assertCountEqual(results, [True, False, False, False])
            changed = replace(self.seal("different message"), message_id=envelope.message_id)
            with self.assertRaises(DeliveryConflictError):
                client.post(self.alice, changed)
            self.assertEqual(client.inbox(self.bob), [envelope])

    def test_retry_after_lost_ack_restart_and_recipient_key_rotation(self):
        committed, stale = self.seal("committed"), self.seal("unsent")
        with local_relay(self.path) as client:
            client.post(self.alice, committed)
        new_key = generate_keypair()
        old_id = fingerprint(self.bob_key)
        with local_relay(self.path) as restarted:
            restarted.replace_key(self.bob, self.password, public_der(new_key), expected_key_id=old_id)
            with self.assertRaises(KeyConflictError):
                restarted.replace_key(self.bob, self.password, public_der(self.bob_key), expected_key_id=old_id)
            self.assertIs(restarted.post(self.alice, committed), False)
            with self.assertRaises(DeliveryConflictError):
                restarted.post(self.alice, stale)
            key = load_public_der(restarted.lookup(self.alice, "bob"))
            fresh = seal_message("fresh", "alice", "bob", key, fingerprint(new_key))
            self.assertTrue(restarted.post(self.alice, fresh))
            self.assertCountEqual(restarted.inbox(self.bob), [committed, fresh])
            self.assertEqual(open_message(committed, "bob", self.bob_key), "committed")
            self.assertEqual(open_message(fresh, "bob", new_key), "fresh")

    def test_tampered_stored_ciphertext_never_opens(self):
        envelope = self.seal()
        with local_relay(self.path) as client:
            client.post(self.alice, envelope)
            changed = bytes([envelope.ciphertext[0] ^ 1]) + envelope.ciphertext[1:]
            damaged = replace(envelope, ciphertext=changed)
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE messages SET envelope = ?", (damaged.to_json(),))
            [received] = client.inbox(self.bob)
            with self.assertRaises(MessageError):
                open_message(received, "bob", self.bob_key)

    def test_reject_malformed_and_oversized_envelopes_before_storage(self):
        envelope = self.seal()
        raw = envelope.to_json().encode()
        data = json.loads(raw)
        invalid = {
            "malformed UTF-8": b"\xff",
            "missing fields": b"{}",
            "duplicate field": b'{"v":1,' + raw[1:],
            "unknown field": json.dumps(dict(data, extra=True)).encode(),
            "unknown version": json.dumps(dict(data, v=2)).encode(),
            "noncanonical Base64": json.dumps(dict(data, nonce="A" * 21 + "B==")).encode(),
        }
        with local_relay(self.path) as client:
            for name, payload in invalid.items():
                with self.subTest(case=name):
                    status, _ = self.request(client, "POST", "/messages", self.alice, payload)
                    self.assertEqual(status, 400)
            status, _ = self.request(
                client, "POST", "/messages", self.alice, b"",
                **{"Content-Length": str(MAX_WIRE_BYTES + 1)},
            )
            self.assertEqual(status, 413)
            self.assertEqual(client.inbox(self.bob), [])
            text = "🙂" * 16_384
            largest = self.seal(text)
            padded = largest.to_json().encode().ljust(MAX_WIRE_BYTES, b" ")
            self.assertEqual(self.request(client, "POST", "/messages", self.alice, padded)[0], 201)
            self.assertEqual(self.request(client, "POST", "/messages", self.alice, padded)[0], 200)
            [stored] = client.inbox(self.bob)
            self.assertEqual(open_message(stored, "bob", self.bob_key), text)


if __name__ == "__main__":
    unittest.main()
