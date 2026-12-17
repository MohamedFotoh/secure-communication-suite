"""Fixed version 1 scrypt settings shared by accounts and private key vaults."""

import hashlib
from threading import Lock

N = 2**17
R = 8
P = 1
SALT_BYTES = 16
_derivation_lock = Lock()


def derive_key(secret: str, salt: bytes) -> bytes:
    """Keep one memory-intensive derivation in flight per process."""
    if not isinstance(salt, bytes) or len(salt) != SALT_BYTES:
        raise ValueError("The scrypt salt must be 16 bytes.")
    if not isinstance(secret, str) or not 1 <= len(secret) <= 1024:
        raise ValueError("Use a secret of 1–1,024 UTF-8 bytes.")
    encoded = secret.encode("utf-8")
    if len(encoded) > 1024:
        raise ValueError("Use a secret of 1–1,024 UTF-8 bytes.")
    with _derivation_lock:
        return hashlib.scrypt(
            encoded, salt=salt, n=N, r=R, p=P, maxmem=256 * 1024**2, dklen=32
        )
