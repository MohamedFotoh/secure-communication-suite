"""Version 1 of the Secure Communication Suite's single-recipient envelope."""

import base64
import binascii
import hmac
import json
import re
import secrets
from dataclasses import dataclass, fields

from Crypto.PublicKey.RSA import RsaKey

from ..crypto import block_cipher, hashing, public_key

MAX_MESSAGE_BYTES = 65_536
MAX_WIRE_BYTES = 128 * 1024
DIGEST_BYTES = 32
_ACCOUNT = re.compile(r"[a-z0-9_]{1,32}")
_MESSAGE_ID = re.compile(r"[0-9a-f]{32}")
_KEY_ID = re.compile(r"[0-9a-f]{64}")
_BINARY_FIELDS = ("wrapped_key", "nonce", "tag", "ciphertext")


class MessageError(ValueError):
    """A received envelope could not be accepted."""


class KeyPinError(ValueError):
    """The supplied recipient key does not match its trusted fingerprint."""


def _identifier(value: str, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def valid_account(name: str) -> bool:
    return _identifier(name, _ACCOUNT)


def _header(sender: str, recipient: str, message_id: str, key_id: str) -> bytes:
    return f"v1|{sender}|{recipient}|{message_id}|{key_id}".encode("ascii")


def _unique_fields(pairs: list[tuple]) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Repeated field")
        result[name] = value
    return result


def _decode_base64(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Expected Base64 text")
    decoded = base64.b64decode(value, validate=True)
    # validate=True alone still accepts alternate padding bits.
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Noncanonical Base64")
    return decoded


@dataclass(frozen=True, slots=True)
class Envelope:
    """Validated header and sealed binary fields. The JSON form uses standard Base64."""

    v: int
    sender: str
    recipient: str
    message_id: str
    key_id: str
    wrapped_key: bytes
    nonce: bytes
    tag: bytes
    ciphertext: bytes

    def __post_init__(self) -> None:
        valid_header = (
            type(self.v) is int and self.v == 1
            and valid_account(self.sender) and valid_account(self.recipient)
            and _identifier(self.message_id, _MESSAGE_ID) and _identifier(self.key_id, _KEY_ID)
        )
        if not valid_header:
            raise MessageError("Invalid envelope.")
        for value, expected in ((self.wrapped_key, 384), (self.nonce, 16), (self.tag, 16)):
            if not isinstance(value, bytes) or len(value) != expected:
                raise MessageError("Invalid envelope.")
        if not isinstance(self.ciphertext, bytes) or not (
            DIGEST_BYTES < len(self.ciphertext) <= DIGEST_BYTES + MAX_MESSAGE_BYTES
        ):
            raise MessageError("Invalid envelope.")

    def to_json(self) -> str:
        data = {field.name: getattr(self, field.name) for field in fields(self)}
        for name in _BINARY_FIELDS:
            data[name] = base64.b64encode(data[name]).decode("ascii")
        return json.dumps(data, separators=(",", ":"), ensure_ascii=True)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "Envelope":
        """Reject invalid wire data before using private keys."""
        try:
            if not isinstance(raw, (str, bytes)) or len(raw) > MAX_WIRE_BYTES:
                raise ValueError("Invalid envelope size or type")
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            elif len(raw.encode("utf-8")) > MAX_WIRE_BYTES:
                raise ValueError("Oversized envelope")
            data = json.loads(raw, object_pairs_hook=_unique_fields)
            if not isinstance(data, dict) or data.keys() != {f.name for f in fields(cls)}:
                raise ValueError("Unexpected envelope fields")
            for name in _BINARY_FIELDS:
                data[name] = _decode_base64(data[name])
            return cls(**data)
        except (ValueError, TypeError, RecursionError, binascii.Error):
            raise MessageError("Invalid envelope.") from None


def seal_message(
    text: str,
    sender: str,
    recipient: str,
    recipient_public_key: RsaKey,
    pinned_fingerprint: str,
) -> Envelope:
    """Seal UTF-8 text for a recipient whose public key has been independently verified."""
    if not valid_account(sender) or not valid_account(recipient):
        raise ValueError("Use 1–32 lowercase ASCII letters, digits or underscores per account.")
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_MESSAGE_BYTES:
        raise ValueError("Message size must be 1–65,536 UTF-8 bytes.")
    message = text.encode("utf-8")
    if len(message) > MAX_MESSAGE_BYTES:
        raise ValueError("Message size must be 1–65,536 UTF-8 bytes.")
    key_id = public_key.fingerprint(recipient_public_key)
    if not _identifier(pinned_fingerprint, _KEY_ID) or not hmac.compare_digest(key_id, pinned_fingerprint):
        raise KeyPinError("Recipient key differs from the trusted fingerprint.")

    message_id = secrets.token_hex(16)
    aad = _header(sender, recipient, message_id, key_id)
    content_key = block_cipher.generate_key()
    nonce, ciphertext, tag = block_cipher.encrypt(content_key, hashing.digest(message) + message, aad)
    wrapped_key = public_key.wrap_key(recipient_public_key, content_key)
    return Envelope(1, sender, recipient, message_id, key_id, wrapped_key, nonce, tag, ciphertext)


def open_message(envelope: Envelope, recipient: str, private_key: RsaKey) -> str:
    """Return text only after recipient, key, tag, digest and UTF-8 checks succeed."""
    try:
        if not isinstance(envelope, Envelope) or envelope.recipient != recipient:
            raise ValueError("Wrong recipient")
        if envelope.key_id != public_key.fingerprint(private_key):
            raise ValueError("Wrong key")
        content_key = public_key.unwrap_key(private_key, envelope.wrapped_key)
        aad = _header(envelope.sender, envelope.recipient, envelope.message_id, envelope.key_id)
        payload = block_cipher.decrypt(content_key, envelope.nonce, envelope.ciphertext, envelope.tag, aad)
        expected, message = payload[:DIGEST_BYTES], payload[DIGEST_BYTES:]
        if not hashing.verify(message, expected):
            raise ValueError("Invalid digest")
        return message.decode("utf-8")
    except (ValueError, TypeError):
        raise MessageError("Message rejected.") from None
