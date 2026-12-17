"""Connect the local key vault to the authenticated public-key directory."""

from pathlib import Path

from ..auth.authentication import AuthService
from ..crypto.public_key import fingerprint, load_public_der
from ..messaging.messages import valid_account
from ..network.transport import RelayClient
from .key_management import KeyVault
from .storage import private_directory


def profile(directory: Path, username: str) -> KeyVault:
    if not valid_account(username):
        raise ValueError("Use 1–32 lowercase ASCII letters, digits or underscores.")
    profiles = private_directory(directory / "profiles")
    return KeyVault(profiles / f"user-{username}")


def _check_secrets(password: str, passphrase: str) -> None:
    if not password or not passphrase or password == passphrase:
        raise ValueError("Choose distinct, nonempty account and vault secrets.")


def register_account(
    service: AuthService | RelayClient, vault: KeyVault, username: str, password: str, passphrase: str
) -> str:
    """Write the local encrypted key before publishing its public half."""
    _check_secrets(password, passphrase)
    with vault.pending_key(passphrase) as public_der:
        service.register(username, password, public_der)
    return fingerprint(load_public_der(public_der))


def current_key_id(service: AuthService | RelayClient, token: str) -> str:
    public_der = service.lookup(token, service.resolve(token))
    return fingerprint(load_public_der(public_der))


def rotate_key(
    service: AuthService | RelayClient, vault: KeyVault, token: str, password: str, passphrase: str
) -> str:
    """Keep earlier records. Only change the directory if its current key still matches."""
    _check_secrets(password, passphrase)
    previous = current_key_id(service, token)
    with vault.pending_key(passphrase) as public_der:
        service.replace_key(token, password, public_der, expected_key_id=previous)
    return fingerprint(load_public_der(public_der))
