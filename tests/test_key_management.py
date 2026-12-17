import hashlib
import os
from pathlib import Path
import stat
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from Crypto.Cipher import AES
from Crypto.PublicKey import RSA

from secure_suite.keys.key_management import KeyVault, VaultError
from secure_suite.messaging.messages import KeyPinError, open_message, seal_message
from secure_suite.crypto.public_key import fingerprint


def derive_reference_key(secret, salt):
    return hashlib.scrypt(
        secret.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=256 * 1024**2, dklen=32
    )


class KeyVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        samples = TemporaryDirectory()
        cls.addClassCleanup(samples.cleanup)
        cls.owner = Path(samples.name) / "bob"
        cls.passphrase = "Bob’s local vault passphrase"
        cls.vault = KeyVault(cls.owner)
        cls.first = cls.vault.create(cls.passphrase)
        cls.second = cls.vault.create(cls.passphrase)
        cls.first_id = hashlib.sha256(cls.first).hexdigest()
        cls.second_id = hashlib.sha256(cls.second).hexdigest()
        cls.record = cls.owner / "keys" / f"{cls.first_id}.vault"
        cls.original = cls.record.read_bytes()

    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.profile = Path(work.name) / "alice"
        self.client = KeyVault(self.profile)
        self.copy = self.profile / "keys" / f"{self.first_id}.vault"

    def test_public_output_and_independent_decryption_of_version_one(self):
        public = RSA.import_key(self.first)
        self.assertFalse(public.has_private())
        self.assertEqual((public.size_in_bits(), public.e), (3072, 65537))
        header = struct.Struct(">B32s16s16s16sH")
        v, raw_id, salt, nonce, tag, size = header.unpack_from(self.original)
        self.assertEqual((v, raw_id.hex(), size), (1, self.first_id, len(self.original) - header.size))
        second = self.owner / "keys" / f"{self.second_id}.vault"
        new = header.unpack_from(second.read_bytes())
        self.assertNotEqual(salt, new[2])
        self.assertNotEqual(nonce, new[3])
        cipher = AES.new(derive_reference_key(self.passphrase, salt), AES.MODE_EAX, nonce=nonce)
        cipher.update(f"vault1|{self.first_id}".encode("ascii"))
        der = cipher.decrypt_and_verify(self.original[header.size:], tag)
        key = RSA.import_key(der)
        self.assertTrue(key.has_private())
        self.assertEqual(key.public_key().export_key(format="DER"), self.first)
        self.assertNotIn(der, self.original)
        self.assertNotIn(self.passphrase.encode(), self.original)

    def test_wrong_passphrase_and_changed_salt_nonce_tag_or_ciphertext(self):
        with self.assertRaises(VaultError) as wrong:
            self.vault.unlock(self.first_id, "incorrect vault password")
        for offset in (33, 49, 65, -1):
            tampered = bytearray(self.original)
            tampered[offset] ^= 1
            self.copy.write_bytes(tampered)
            self.copy.chmod(0o600)
            with self.subTest(offset=offset), self.assertRaises(VaultError) as failure:
                self.client.unlock(self.first_id, self.passphrase)
            self.assertEqual(str(failure.exception), str(wrong.exception))

    def test_bad_format_and_paths_rejected_before_scrypt(self):
        with patch("secure_suite.keys.key_management.derive_key") as derive:
            for data in (b"", b"\x02" + self.original[1:], self.original[:-1],
                         self.original + b"\x00", self.original + bytes(4096)):
                self.copy.write_bytes(data)
                self.copy.chmod(0o600)
                with self.subTest(size=len(data)), self.assertRaises(VaultError):
                    self.client.unlock(self.first_id, self.passphrase)
            for invalid in ("../bob", "A" * 64, None, self.second_id):
                with self.subTest(key_id=invalid), self.assertRaises(VaultError):
                    self.client.unlock(invalid, self.passphrase)
            self.vault.backup(self.second_id, self.profile / "copy.vault")
            self.copy.write_bytes((self.profile / "copy.vault").read_bytes())
            with self.assertRaises(VaultError):
                self.client.unlock(self.first_id, self.passphrase)
            derive.assert_not_called()

    def test_valid_tag_over_another_private_key_still_fails_identity_check(self):
        other = self.vault.unlock(self.second_id, self.passphrase)
        salt = os.urandom(16)
        cipher = AES.new(derive_reference_key(self.passphrase, salt), AES.MODE_EAX)
        cipher.update(f"vault1|{self.first_id}".encode("ascii"))
        ciphertext, tag = cipher.encrypt_and_digest(other.export_key(format="DER", pkcs=8))
        header = struct.pack(
            ">B32s16s16s16sH", 1, bytes.fromhex(self.first_id), salt, cipher.nonce, tag, len(ciphertext)
        )
        self.copy.write_bytes(header + ciphertext)
        self.copy.chmod(0o600)
        with self.assertRaises(VaultError):
            self.client.unlock(self.first_id, self.passphrase)

    def test_backup_is_recoverable_and_cannot_overwrite_existing_file(self):
        self.assertEqual(self.vault.backup(self.first_id, self.copy), self.copy)
        with self.assertRaisesRegex(FileExistsError, "^A backup of this key already exists"):
            self.vault.backup(self.second_id, self.copy)
        self.assertEqual(self.copy.read_bytes(), self.original)
        with self.assertRaisesRegex(FileNotFoundError, "^The backup folder .* does not exist"):
            self.vault.backup(self.first_id, self.copy.parent / "missing" / "copy.vault")
        restored = KeyVault(self.profile).unlock(self.first_id, self.passphrase)
        self.assertEqual(fingerprint(restored), self.first_id)

    def test_publication_refusal_rolls_back_only_the_new_key(self):
        self.vault.backup(self.first_id, self.copy)
        replacement = self.vault.unlock(self.second_id, self.passphrase)
        candidate = self.profile / "keys" / f"{self.second_id}.vault"
        with patch("secure_suite.keys.key_management.public_key.generate_keypair", return_value=replacement):
            with self.assertRaisesRegex(ValueError, "stale key"):
                with self.client.pending_key(self.passphrase) as proposed:
                    self.assertEqual(proposed, self.second)
                    self.assertTrue(candidate.exists())
                    raise ValueError("stale key")
            self.assertFalse(candidate.exists())
            self.assertEqual(self.copy.read_bytes(), self.original)
            with self.assertRaises(OSError):
                with self.client.pending_key(self.passphrase):
                    raise OSError("uncertain publication")
            self.assertTrue(candidate.exists())
            self.assertEqual(self.copy.read_bytes(), self.original)

    def test_rotation_requires_reconfirmation_and_retains_old_mail(self):
        with self.assertRaises(KeyPinError):
            self.client.trusted_key("bob", self.first)
        self.client.confirm("bob", self.first, self.first_id)
        client = KeyVault(self.profile)
        old_public = client.trusted_key("bob", self.first)
        old = seal_message("previous letter", "alice", "bob", old_public, self.first_id)
        with self.assertRaises(KeyPinError):
            client.trusted_key("bob", self.second)
        with self.assertRaises(KeyPinError):
            client.confirm("bob", self.second, self.first_id)
        self.assertEqual(client.trusted_key("bob", self.first), old_public)
        client.confirm("bob", self.second, self.second_id)
        with self.assertRaises(KeyPinError):
            client.trusted_key("bob", self.first)
        new_public = client.trusted_key("bob", self.second)
        new = seal_message("رسالة جديدة", "alice", "bob", new_public, self.second_id)
        reopened = KeyVault(self.owner)
        for message, expected in ((old, "previous letter"), (new, "رسالة جديدة")):
            key = reopened.unlock(message.key_id, self.passphrase)
            self.assertEqual(open_message(message, "bob", key), expected)

    def test_pins_are_account_scoped_and_reject_invalid_confirmations(self):
        for name in ("", "../bob", "Bob", "a/b", "x" * 33):
            with self.subTest(account=name), self.assertRaises(KeyPinError):
                self.client.confirm(name, self.first, self.first_id)
        with self.assertRaises(KeyPinError):
            self.client.confirm("bob", self.first, self.first_id[:16])
        with self.assertRaises(ValueError):
            self.client.confirm("bob", b"malformed key", self.first_id)
        self.client.confirm("bob", self.first, self.first_id)
        with self.assertRaises(KeyPinError):
            self.client.trusted_key("eve", self.first)
        with self.assertRaises(KeyPinError):
            self.client.trusted_key("bob", b"malformed key")
        pin = self.profile / "pins" / "user-bob.sha256"
        pin.write_bytes(pin.read_bytes() + b"\n")
        with self.assertRaises(KeyPinError):
            self.client.trusted_key("bob", self.first)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_private_permissions_and_symlink_rejection(self):
        self.vault.backup(self.first_id, self.profile / "safe.vault")
        self.client.confirm("bob", self.first, self.first_id)
        for folder in (self.profile, self.profile / "pins", self.owner / "keys"):
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        for file in (self.record, self.profile / "safe.vault", self.profile / "pins" / "user-bob.sha256"):
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        self.vault.backup(self.first_id, self.copy)
        self.copy.chmod(0o644)
        with self.assertRaises(VaultError):
            self.client.unlock(self.first_id, self.passphrase)
        self.copy.unlink()
        self.copy.symlink_to(self.record)
        with self.assertRaises(VaultError):
            self.client.unlock(self.first_id, self.passphrase)


if __name__ == "__main__":
    unittest.main()
