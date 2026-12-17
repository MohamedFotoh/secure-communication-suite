"""RSA-OAEP key transport and public-key identification for the suite."""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature.pss import MGF1

from . import hashing
from .block_cipher import KEY_BYTES

RSA_BITS = 3072
PUBLIC_EXPONENT = 65537
WRAPPED_BYTES = RSA_BITS // 8


def generate_keypair() -> RSA.RsaKey:
    return RSA.generate(RSA_BITS, e=PUBLIC_EXPONENT)


def _validate_rsa(key: RSA.RsaKey) -> None:
    if not isinstance(key, RSA.RsaKey):
        raise TypeError("expected an RSA key")
    if key.size_in_bits() != RSA_BITS or key.e != PUBLIC_EXPONENT:
        raise ValueError("expected a 3072-bit RSA key with public exponent 65537")


def load_public_der(data: bytes) -> RSA.RsaKey:
    """Accept only the directory's canonical RSA SubjectPublicKeyInfo encoding."""
    if not isinstance(data, bytes) or not 1 <= len(data) <= 512:
        raise ValueError("Invalid public key.")
    try:
        key = RSA.import_key(data)
        _validate_rsa(key)
        if key.has_private() or key.export_key(format="DER") != data:
            raise ValueError("Invalid public key.")
    except (ValueError, TypeError, IndexError, OverflowError):
        raise ValueError("Invalid public key.") from None
    return key


def fingerprint(key: RSA.RsaKey) -> str:
    """Return lowercase SHA-256 hex over the public SubjectPublicKeyInfo DER."""
    _validate_rsa(key)
    public_der = key.public_key().export_key(format="DER")
    return hashing.digest(public_der).hex()


def _oaep(key: RSA.RsaKey):
    return PKCS1_OAEP.new(
        key,
        hashAlgo=SHA256,
        mgfunc=lambda seed, size: MGF1(seed, size, SHA256),
        label=b"",
    )


def wrap_key(public_key: RSA.RsaKey, key: bytes) -> bytes:
    """Wrap one AES-256 key for the recipient using randomized OAEP."""
    _validate_rsa(public_key)
    if public_key.has_private():
        raise ValueError("provide the recipient's public key for wrapping")
    if not isinstance(key, bytes):
        raise TypeError("content key must be bytes")
    if len(key) != KEY_BYTES:
        raise ValueError("expected a 32-byte content key")
    return _oaep(public_key).encrypt(key)


def unwrap_key(private_key: RSA.RsaKey, wrapped: bytes) -> bytes:
    """Recover one content key, rejecting invalid OAEP and invalid key lengths."""
    _validate_rsa(private_key)
    if not private_key.has_private():
        raise ValueError("a private key is required for unwrapping")
    if not isinstance(wrapped, bytes):
        raise TypeError("wrapped key must be bytes")
    if len(wrapped) != WRAPPED_BYTES:
        raise ValueError("invalid wrapped key")
    try:
        key = _oaep(private_key).decrypt(wrapped)
    except ValueError:
        raise ValueError("invalid wrapped key") from None
    if len(key) != KEY_BYTES:
        raise ValueError("invalid wrapped key")
    return key
