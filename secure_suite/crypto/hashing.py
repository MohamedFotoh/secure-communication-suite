"""SHA-256 of the exact input bytes."""

import hashlib
import hmac


def digest(data: bytes) -> bytes:
    """Return the 32-byte binary digest used in the encrypted payload."""
    if not isinstance(data, bytes):
        raise TypeError("hash input must be bytes")
    return hashlib.sha256(data).digest()


def verify(data: bytes, expected: bytes) -> bool:
    if not isinstance(expected, bytes):
        raise TypeError("expected digest must be bytes")
    return hmac.compare_digest(digest(data), expected)
