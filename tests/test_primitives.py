import math
import unittest
from unittest.mock import patch

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from secure_suite import block_cipher, hashing, public_key


class BlockCipherTests(unittest.TestCase):
    def test_wycheproof_aes_256_eax_vector(self):
        # C2SP / Project Wycheproof, aes_eax_test.json, tcId 162.
        # https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_eax_test.json
        key = bytes.fromhex("7517c973a9de3614431e3198f4ddc0f8dc33862654649e9ff7838635bb278231")
        nonce = bytes.fromhex("42f82085c08afd5b19a9491a79cd8119")
        aad = bytes.fromhex("e9ee894ad5b0781d")
        payload = bytes.fromhex("d17fbed25ad5f72477580b9e82a7b883")
        ciphertext = bytes.fromhex("0b70b24253b2e1c3ef1165925b5c5e57")
        tag = bytes.fromhex("45009a2a101877ed70e58f2e5910004f")

        with patch.object(block_cipher, "get_random_bytes", return_value=nonce) as random_bytes:
            self.assertEqual(block_cipher.encrypt(key, payload, aad), (nonce, ciphertext, tag))
        random_bytes.assert_called_once_with(16)
        self.assertEqual(block_cipher.decrypt(key, nonce, ciphertext, tag, aad), payload)

    def test_fresh_key_and_nonce(self):
        key = block_cipher.generate_key()
        self.assertEqual(len(key), 32)
        self.assertNotEqual(key, block_cipher.generate_key())
        first = block_cipher.encrypt(key, b"same message", b"header")
        second = block_cipher.encrypt(key, b"same message", b"header")
        self.assertNotEqual(first[0], second[0])
        self.assertEqual(len(first[0]), 16)
        self.assertEqual(len(first[2]), 16)

    def test_reject_altered_inputs(self):
        key = block_cipher.generate_key()
        aad = b"header"
        nonce, ciphertext, tag = block_cipher.encrypt(key, b"content", aad)
        original = [key, nonce, ciphertext, tag, aad]
        for index, name in enumerate(("key", "nonce", "ciphertext", "tag", "header")):
            with self.subTest(changed=name):
                inputs = original.copy()
                value = inputs[index]
                inputs[index] = bytes([value[0] ^ 1]) + value[1:]
                with self.assertRaises(ValueError):
                    block_cipher.decrypt(*inputs)

    def test_reject_other_aes_profiles(self):
        with self.assertRaises(ValueError):
            block_cipher.encrypt(bytes(16), b"message", b"")
        with self.assertRaises(ValueError):
            block_cipher.decrypt(bytes(32), bytes(15), b"", bytes(16), b"")
        with self.assertRaises(ValueError):
            block_cipher.decrypt(bytes(32), bytes(16), b"", bytes(15), b"")
        with self.assertRaises(TypeError):
            block_cipher.encrypt(bytes(32), "not bytes", b"")


class HashingTests(unittest.TestCase):
    def test_nist_sha256_vectors(self):
        # NIST, SHA-256 Examples, one-block and two-block messages.
        # https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf
        examples = (
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        )
        for content, expected_hex in examples:
            with self.subTest(content=content):
                expected = bytes.fromhex(expected_hex)
                self.assertEqual(hashing.digest(content), expected)
                self.assertTrue(hashing.verify(content, expected))
                self.assertFalse(hashing.verify(content + b" ", expected))
                self.assertFalse(hashing.verify(content, expected[:-1]))
