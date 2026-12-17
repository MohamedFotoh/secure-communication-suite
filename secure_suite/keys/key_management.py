"""Encrypted client keys and independently verified recipient fingerprints."""

from collections.abc import Iterator
from contextlib import contextmanager
import os
import re
import secrets
import stat
import struct
from pathlib import Path

from Crypto.PublicKey import RSA

from ..crypto import block_cipher, public_key
from ..crypto.kdf import SALT_BYTES, derive_key
from ..messaging.messages import KeyPinError, valid_account
from .storage import atomic_write, private_directory


# Version, public fingerprint, salt, nonce, tag, then ciphertext length in bytes.
_VERSION = 1
_HEADER = struct.Struct(">B32s16s16s16sH")
_MIN_DER_BYTES = 1024
_MAX_DER_BYTES = 4096
_KEY_ID = re.compile(r"[0-9a-f]{64}")


class VaultError(ValueError):
    """A private key could not be recovered from the local vault."""


def _aad(key_id: str) -> bytes:
    return f"vault{_VERSION}|{key_id}".encode("ascii")


def _read_bounded(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Expected a regular file.")
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise PermissionError("Expected an owner-only file.")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Record is too long.")
    return data


class KeyVault:
    """One local profile. Key rotation adds a new record and retains older keys."""

    def __init__(self, directory: Path) -> None:
        self.directory = private_directory(directory)
        self._keys = private_directory(self.directory / "keys")
        self._pins = private_directory(self.directory / "pins")

    def create(self, passphrase: str) -> bytes:
        """Store a new encrypted private key and return only its public SPKI DER."""
        salt = secrets.token_bytes(SALT_BYTES)
        vault_key = derive_key(passphrase, salt)
        private = public_key.generate_keypair()
        key_id = public_key.fingerprint(private)
        private_der = private.export_key(format="DER", pkcs=8)
        nonce, ciphertext, tag = block_cipher.encrypt(vault_key, private_der, _aad(key_id))
        header = _HEADER.pack(_VERSION, bytes.fromhex(key_id), salt, nonce, tag, len(ciphertext))
        atomic_write(self._keys / f"{key_id}.vault", header + ciphertext)
        return private.public_key().export_key(format="DER")

    @contextmanager
    def pending_key(self, passphrase: str) -> Iterator[bytes]:
        """Roll back a rejected key, but keep it if the server may have accepted it."""
        public_der = self.create(passphrase)
        try:
            yield public_der
        except ValueError:
            key_id = public_key.fingerprint(public_key.load_public_der(public_der))
            (self._keys / f"{key_id}.vault").unlink(missing_ok=True)
            raise

    def _read_record(self, key_id: str) -> bytes:
        """Check the identifier, format and bounds before any expensive derivation."""
        if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
            raise VaultError("Cannot read vault record.")
        try:
            data = _read_bounded(self._keys / f"{key_id}.vault", _HEADER.size + _MAX_DER_BYTES)
            version, stored_id, _, _, _, size = _HEADER.unpack_from(data)
            if version != _VERSION or stored_id.hex() != key_id:
                raise ValueError("Record identity mismatch.")
            if size < _MIN_DER_BYTES or len(data) != _HEADER.size + size:
                raise ValueError("Invalid record length.")
            return data
        except (OSError, ValueError, struct.error):
            raise VaultError("Cannot read vault record.") from None

    def unlock(self, key_id: str, passphrase: str) -> RSA.RsaKey:
        """Authenticate the record before loading or returning its private key."""
        try:
            data = self._read_record(key_id)
            _, _, salt, nonce, tag, _ = _HEADER.unpack_from(data)
            vault_key = derive_key(passphrase, salt)
            private_der = block_cipher.decrypt(
                vault_key, nonce, data[_HEADER.size:], tag, _aad(key_id)
            )
            private = RSA.import_key(private_der)
            if not private.has_private() or public_key.fingerprint(private) != key_id:
                raise ValueError("Key identity mismatch.")
            return private
        except (ValueError, TypeError, IndexError):
            raise VaultError("Cannot unlock private key.") from None

    def backup(self, key_id: str, destination: Path) -> Path:
        """Copy the encrypted record. Never overwrite an existing file."""
        destination = Path(destination)
        record = self._read_record(key_id)
        try:
            atomic_write(destination, record)
        except FileExistsError:
            raise FileExistsError(
                f"A backup of this key already exists at {destination}. "
                "Choose another folder or move the existing file first."
            ) from None
        except FileNotFoundError:
            raise FileNotFoundError(
                f"The backup folder {destination.parent} does not exist. Create it first."
            ) from None
        return destination

    def _pin_path(self, username: str) -> Path:
        if not valid_account(username):
            raise KeyPinError("Invalid recipient account.")
        return self._pins / f"user-{username}.sha256"

    def confirm(self, username: str, public_der: bytes, verified_fingerprint: str) -> None:
        """Pin only a full fingerprint confirmed through a separate trusted channel."""
        path = self._pin_path(username)
        key_id = public_key.fingerprint(public_key.load_public_der(public_der))
        if verified_fingerprint != key_id:
            raise KeyPinError("Fingerprint confirmation failed.")
        atomic_write(path, key_id.encode("ascii"), overwrite=True)

    def trusted_key(self, username: str, public_der: bytes) -> RSA.RsaKey:
        """Reject first contact and key changes until explicitly confirmed."""
        path = self._pin_path(username)
        try:
            saved = _read_bounded(path, 64)
            candidate = public_key.load_public_der(public_der)
            if saved == public_key.fingerprint(candidate).encode("ascii"):
                return candidate
        except (OSError, ValueError, TypeError):
            pass
        raise KeyPinError("Verify the recipient fingerprint before sending.")
