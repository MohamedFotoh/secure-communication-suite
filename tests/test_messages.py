import base64
from dataclasses import replace
import hashlib
import json
import unittest

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256

from secure_suite.messaging.messages import Envelope, KeyPinError, MessageError, open_message, seal_message
from secure_suite.crypto.public_key import fingerprint, generate_keypair


def header_bytes(envelope):
    fields = ("v1", envelope.sender, envelope.recipient, envelope.message_id, envelope.key_id)
    return "|".join(fields).encode("ascii")


def first_byte_changed(value):
    return bytes([value[0] ^ 1]) + value[1:]


class MessageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = generate_keypair()
        cls.public = cls.private.public_key()
        cls.pin = fingerprint(cls.public)
        cls.other_private = generate_keypair()
        cls.sample = seal_message("Meet at 10", "alice", "bob", cls.public, cls.pin)

    def seal(self, text):
        return seal_message(text, "alice", "bob", self.public, self.pin)

    def read(self, envelope):
        return open_message(envelope, "bob", self.private)

    def unwrap_with_reference_library(self, envelope):
        return PKCS1_OAEP.new(self.private, hashAlgo=SHA256).decrypt(envelope.wrapped_key)

    def with_authenticated_payload(self, payload):
        # A valid tag isolates the inner digest and UTF-8 checks.
        key = self.unwrap_with_reference_library(self.sample)
        cipher = AES.new(key, AES.MODE_EAX)
        cipher.update(header_bytes(self.sample))
        ciphertext, tag = cipher.encrypt_and_digest(payload)
        return replace(self.sample, nonce=cipher.nonce, ciphertext=ciphertext, tag=tag)

    def test_example_message_decodes_with_independent_primitives(self):
        envelope = self.sample
        self.assertEqual((envelope.v, envelope.sender, envelope.recipient), (1, "alice", "bob"))
        self.assertRegex(envelope.message_id, r"\A[0-9a-f]{32}\Z")
        expected_pin = hashlib.sha256(self.public.export_key(format="DER")).hexdigest()
        self.assertEqual(envelope.key_id, expected_pin)
        self.assertEqual(len(envelope.wrapped_key), 384)
        self.assertEqual(len(envelope.nonce), 16)
        self.assertEqual(len(envelope.tag), 16)
        self.assertEqual(len(envelope.ciphertext), 42)
        key = self.unwrap_with_reference_library(envelope)
        self.assertEqual(len(key), 32)
        cipher = AES.new(key, AES.MODE_EAX, nonce=envelope.nonce)
        cipher.update(header_bytes(envelope))
        payload = cipher.decrypt_and_verify(envelope.ciphertext, envelope.tag)
        self.assertEqual(payload, hashlib.sha256(b"Meet at 10").digest() + b"Meet at 10")

    def test_exact_utf8_round_trip_and_byte_limits(self):
        for text in ("x", "مرحبا", "e\u0301\x00🙂\n", "🙂" * 16_384):
            with self.subTest(byte_count=len(text.encode("utf-8"))):
                envelope = Envelope.from_json(self.seal(text).to_json())
                self.assertEqual(self.read(envelope), text)
                self.assertEqual(len(envelope.ciphertext), 32 + len(text.encode("utf-8")))
        for text in ("", "🙂" * 16_384 + "a", "\ud800"):
            with self.subTest(characters=len(text)), self.assertRaises(ValueError):
                self.seal(text)

    def test_repeated_sends_use_independent_keys_nonces_and_ids(self):
        envelopes = [self.seal("again") for _ in range(3)]
        self.assertEqual(len({e.message_id for e in envelopes}), 3)
        self.assertEqual(len({e.nonce for e in envelopes}), 3)
        self.assertEqual(len({self.unwrap_with_reference_library(e) for e in envelopes}), 3)

    def test_pin_mismatch_and_account_name_validation(self):
        with self.assertRaises(KeyPinError):
            seal_message("test", "alice", "bob", self.public, fingerprint(self.other_private.public_key()))
        for name in ("", "A", "a|b", "alice\n", "é", "x" * 33):
            with self.subTest(name=name), self.assertRaises(ValueError):
                seal_message("test", name, "bob", self.public, self.pin)
        for name in ("a", "abc_123", "z" * 32):
            with self.subTest(name=name):
                envelope = seal_message("test", "alice", name, self.public, self.pin)
                self.assertEqual(open_message(envelope, name, self.private), "test")

    def test_rejects_altered_fields_wrong_recipient_and_wrong_private_key(self):
        sample = self.sample
        fields = {
            "sender": "eve",
            "message_id": "0" * 32 if sample.message_id != "0" * 32 else "1" * 32,
            "key_id": fingerprint(self.other_private.public_key()),
            "wrapped_key": first_byte_changed(sample.wrapped_key),
            "nonce": first_byte_changed(sample.nonce),
            "tag": first_byte_changed(sample.tag),
            "ciphertext": first_byte_changed(sample.ciphertext),
        }
        for field, value in fields.items():
            with self.subTest(field=field), self.assertRaises(MessageError):
                self.read(replace(sample, **{field: value}))
        with self.assertRaises(MessageError):
            open_message(sample, "eve", self.private)
        with self.assertRaises(MessageError):
            open_message(replace(sample, recipient="eve"), "eve", self.private)
        with self.assertRaises(MessageError):
            open_message(sample, "bob", self.other_private)

    def test_digest_failure_oaep_failure_and_tag_failure_share_public_error(self):
        text = b"Meet at 10"
        wrong_digest = first_byte_changed(hashlib.sha256(text).digest())
        damaged = (
            self.with_authenticated_payload(wrong_digest + text),
            replace(self.sample, wrapped_key=first_byte_changed(self.sample.wrapped_key)),
            replace(self.sample, tag=first_byte_changed(self.sample.tag)),
        )
        errors = []
        for envelope in damaged:
            with self.assertRaises(MessageError) as failure:
                self.read(envelope)
            errors.append(str(failure.exception))
        self.assertEqual(len(set(errors)), 1)

    def test_valid_tag_and_digest_cannot_make_invalid_utf8_displayable(self):
        invalid_utf8 = b"\xff\xc0"
        payload = hashlib.sha256(invalid_utf8).digest() + invalid_utf8
        with self.assertRaises(MessageError):
            self.read(self.with_authenticated_payload(payload))

    def test_json_round_trip_uses_exact_fields_padded_base64_and_accepts_reordering(self):
        sample = self.sample
        wire = json.loads(sample.to_json())
        self.assertEqual(set(wire), {
            "v", "sender", "recipient", "message_id", "key_id", "wrapped_key", "nonce", "tag", "ciphertext",
        })
        for name in ("wrapped_key", "nonce", "tag", "ciphertext"):
            expected = base64.b64encode(getattr(sample, name)).decode("ascii")
            self.assertEqual(wire[name], expected)
        reversed_fields = dict(reversed(list(wire.items())))
        encoded = json.dumps(reversed_fields, indent=2).encode("utf-8")
        self.assertEqual(Envelope.from_json(encoded), sample)
        self.assertEqual(self.read(Envelope.from_json(encoded)), "Meet at 10")

    def test_wire_parser_rejects_absent_extra_duplicate_and_non_object_json(self):
        wire = json.loads(self.sample.to_json())
        for name in wire:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                Envelope.from_json(json.dumps({k: v for k, v in wire.items() if k != name}))
        duplicate = '{"v":1,' + json.dumps(wire)[1:]
        for raw in (json.dumps(dict(wire, surplus=0)), duplicate, "[]", "null", "{", b"\xff"):
            with self.subTest(example=raw[:15]), self.assertRaises(ValueError):
                Envelope.from_json(raw)

    def test_wire_parser_rejects_oversized_input_even_when_excess_is_whitespace(self):
        wire = self.sample.to_json().encode("utf-8")
        self.assertEqual(Envelope.from_json(wire.ljust(128 * 1024, b" ")), self.sample)
        with self.assertRaises(ValueError):
            Envelope.from_json(wire.ljust(128 * 1024 + 1, b" "))

    def test_wire_parser_rejects_invalid_types_alphabets_and_lengths(self):
        wire = json.loads(self.sample.to_json())
        cases = {
            "v": [True, 1.0, "1", 2],
            "sender": ["Alice", "a|b", "a\n", None],
            "recipient": ["", "b" * 33, "ب"],
            "message_id": ["a" * 31, "A" * 32, "z" * 32],
            "key_id": ["b" * 63, "B" * 64],
            "wrapped_key": [base64.b64encode(bytes(383)).decode("ascii")],
            "nonce": [123, "AA==", wire["nonce"].rstrip("="), wire["nonce"] + "\n", "!" + wire["nonce"][1:]],
            "tag": [base64.b64encode(bytes(17)).decode("ascii")],
            "ciphertext": [base64.b64encode(bytes(n)).decode("ascii") for n in (32, 65_569)],
        }
        for name, variants in cases.items():
            for index, invalid in enumerate(variants):
                with self.subTest(field=name, variant=index), self.assertRaises(ValueError):
                    Envelope.from_json(json.dumps(dict(wire, **{name: invalid})))

    def test_wire_parser_rejects_base64_with_nonzero_pad_bits(self):
        # Both strings decode to the same bytes, but only one is canonical.
        canonical = base64.b64encode(bytes(16)).decode("ascii")
        noncanonical = canonical[:-3] + "B=="
        self.assertEqual(base64.b64decode(canonical), base64.b64decode(noncanonical))
        wire = json.loads(self.sample.to_json())
        with self.assertRaises(ValueError):
            Envelope.from_json(json.dumps(dict(wire, nonce=noncanonical)))


if __name__ == "__main__":
    unittest.main()
