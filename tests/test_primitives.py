import math
import unittest
from unittest.mock import patch

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from secure_suite.crypto import block_cipher, hashing, public_key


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


class PublicKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = public_key.generate_keypair()
        cls.public = cls.private.public_key()

    def test_wycheproof_rsa_oaep_vector(self):
        # Wycheproof's PUBLIC test fixture, never used by the demo or generated accounts.
        # rsa_oaep_3072_sha256_mgf1sha256_test.json, tcId 7, empty label.
        # https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/rsa_oaep_3072_sha256_mgf1sha256_test.json
        p = int(
            "00f5eca16e0e83696b0ed9ac8a812545daba55f20a964c4e6343604a7f2be286"
            "0fce9fa16a1cc92120939deb88dff68550383ead851fac07ad1b2e8a9b2bb695"
            "25d96ceabb7ee83ce50f08d649107f449a14521a6893f3f3c5c5a703b2fc28bf"
            "cfe261a4f7f450558080deaeaab651c7a9ae586c1e7f5c52cda93e40aac908e4"
            "e3357984fc116af9cbe9539bc7a8d3b351a73ea5c2413d1da2e0b448b454670a"
            "ca89ffe73b1401e9b8554fc3f23d6c904623251a1d29962ca9b26d973345bc4c"
            "5f",
            16,
        )
        q = int(
            "00cf25446f59cf512919ddbfcfa2d9670495ad92b6f295d61032057f9da6dbef"
            "c4510a623c2b47a5220082a3bc42af1a144f98c9ee4fdae41be0ec501ccc94b2"
            "b0640191099b355611160deb327e8ace018b898025ef470e4373ec1d97f669e2"
            "98e1d845c6553c0a546ccb168d5b510dbe6018fd4ed9a3545f9bdb81968f4a6d"
            "7c790e5c34729a8efb496086fa1300249ab8b28f38951d7bee1c127ac3c4d0bd"
            "596edee1e9d17781dbb8227d7b5d76ce8b8bce03c5d339b9757981610848c55c"
            "dd",
            16,
        )
        e = 65537
        d = pow(e, -1, math.lcm(p - 1, q - 1))
        fixture = RSA.construct((p * q, e, d, p, q))
        wrapped = bytes.fromhex(
            "0351794ac968e26863bfa67aa4d602c725b79ca9a4cd907a9e03c7575b975bfd"
            "99fa491b5bc3f93e1eac5b48d95090e10a29d9e4edce709c74886ee2d5067bca"
            "bab044e239cb4c23e1ffa8a8666fbdc706ecf49225697fb6f1a095e20dcca490"
            "90548d9fd0b8533b090823a76ce6c8c8a139a20b3e930a8d2ef8d868fd92c086"
            "c06a86c172e40e76f9920a6de6ab2fbff2cbe029b685dbc20da94e84442050b0"
            "128200446bf227eca935e1bfa8c89ec3454ea3a82cc792a2512d8513f2ddaf17"
            "2e35e735ad69a5f892ad0c216e84ea9e92129d8272db269173cbc525e61fdfa5"
            "533e2e69a4670ed95f4958c684476c208002667fc7f687260eb54d9cea88bbfe"
            "b7b6d7aa640cf0ad0af22ecae17034c762bf832a9e8ef090926c5ad4fe6a15b6"
            "e5ef69da001bb7fbc608bc024bcf38e157dbb57974169bdf302ec177e48d15a1"
            "d0c919d9b8862cd91d454a96df1c720561928e282b9e922d0d8218d65b74bb74"
            "0cb7cf7455e97a5e6bba07424382c31c37549d7f29bf7e2e23093ee861dce0ef"
        )
        expected = bytes.fromhex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        self.assertEqual(public_key.unwrap_key(fixture, wrapped), expected)

    def test_generated_key_and_wrap_roundtrip(self):
        self.assertTrue(self.private.has_private())
        self.assertEqual((self.public.size_in_bits(), self.public.e), (3072, 65537))
        key = bytes(range(32))
        wrapped = public_key.wrap_key(self.public, key)
        self.assertEqual(len(wrapped), 384)
        self.assertNotEqual(wrapped, public_key.wrap_key(self.public, key))
        self.assertEqual(public_key.unwrap_key(self.private, wrapped), key)
        with self.assertRaises(ValueError):
            public_key.unwrap_key(public_key.generate_keypair(), wrapped)

    def test_fingerprint_canonical_public_encoding(self):
        expected = SHA256.new(self.public.export_key(format="DER")).hexdigest()
        self.assertEqual(public_key.fingerprint(self.private), expected)
        self.assertEqual(public_key.fingerprint(RSA.import_key(self.public.export_key())), expected)

    def test_reject_wrong_rsa_size_exponent_or_key_direction(self):
        bad_keys = (
            RSA.generate(1024).public_key(),
            RSA.construct((self.public.n, 3)),
            self.private,
        )
        for key in bad_keys:
            with self.subTest(bits=key.size_in_bits(), e=key.e, private=key.has_private()):
                with self.assertRaises(ValueError):
                    public_key.wrap_key(key, bytes(32))
        with self.assertRaises(ValueError):
            public_key.unwrap_key(self.public, bytes(384))

    def test_reject_invalid_wrapped_key_and_wrong_recovered_length(self):
        for size in (0, 16, 31, 33):
            with self.subTest(content_key_bytes=size):
                with self.assertRaises(ValueError):
                    public_key.wrap_key(self.public, bytes(size))
        for wrapped in (bytes(383), bytes(384), bytes(385)):
            with self.assertRaises(ValueError):
                public_key.unwrap_key(self.private, wrapped)
        short_key = PKCS1_OAEP.new(self.public, hashAlgo=SHA256).encrypt(b"short")
        with self.assertRaises(ValueError):
            public_key.unwrap_key(self.private, short_key)
