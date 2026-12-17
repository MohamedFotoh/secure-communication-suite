"""Authenticate the routing header and encrypt a payload with AES-256-EAX."""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_BYTES = 32
NONCE_BYTES = 16
TAG_BYTES = 16


def generate_key() -> bytes:
    return get_random_bytes(KEY_BYTES)


def _cipher(key: bytes, nonce: bytes, aad: bytes):
    if not isinstance(key, bytes) or not isinstance(nonce, bytes) or not isinstance(aad, bytes):
        raise TypeError("key, nonce and associated data must be bytes")
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise ValueError("AES-EAX requires a 32-byte key and a 16-byte nonce in this suite")
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce, mac_len=TAG_BYTES)
    cipher.update(aad)
    return cipher


def encrypt(key: bytes, payload: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
    """Seal bytes under a fresh nonce and return (nonce, ciphertext, tag)."""
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    nonce = get_random_bytes(NONCE_BYTES)
    ciphertext, tag = _cipher(key, nonce, aad).encrypt_and_digest(payload)
    return nonce, ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    """Return the authenticated payload. A failed tag check raises ValueError."""
    if not isinstance(ciphertext, bytes) or not isinstance(tag, bytes):
        raise TypeError("ciphertext and tag must be bytes")
    if len(tag) != TAG_BYTES:
        raise ValueError("expected a 16-byte EAX tag")
    return _cipher(key, nonce, aad).decrypt_and_verify(ciphertext, tag)
