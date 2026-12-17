"""Client operations. Private keys, passphrases and read markers stay on the client."""

from dataclasses import dataclass
import ssl

from ..crypto.public_key import fingerprint
from ..keys.key_management import KeyVault, VaultError
from ..keys.storage import atomic_write, private_directory
from ..network.transport import RelayClient
from .messages import Envelope, MessageError, open_message
from .worker import EncryptionWorker


@dataclass(frozen=True)
class Letter:
    sender: str
    text: str


def send(client: RelayClient, token: str, vault: KeyVault, recipient: str, text: str) -> Envelope:
    """Verify the contact and reuse the same envelope if a reply is lost."""
    sender = client.resolve(token)
    key = vault.trusted_key(recipient, client.lookup(token, recipient))
    with EncryptionWorker() as worker:
        envelope = worker.submit(text, sender, recipient, key, fingerprint(key)).result()
    try:
        client.post(token, envelope)
    except ssl.SSLError:
        raise
    except OSError:
        client.post(token, envelope)
    return envelope


def receive(
    client: RelayClient, token: str, vault: KeyVault, passphrase: str, *, history: bool = False
) -> tuple[list[Letter], int]:
    """Return verified letters and the number that could not be opened."""
    owner = client.resolve(token)
    receipts = private_directory(vault.directory / "receipts")
    keys = {}
    letters = []
    failed = 0
    for item in client.inbox(token):
        marker = receipts / f"{item.sender}-{item.message_id}"
        if not history and marker.exists():
            continue
        if item.key_id not in keys:
            try:
                keys[item.key_id] = vault.unlock(item.key_id, passphrase)
            except VaultError:
                keys[item.key_id] = None
        private = keys[item.key_id]
        if private is None:
            failed += 1
            continue
        try:
            text = open_message(item, owner, private)
        except MessageError:
            failed += 1
            continue
        # A concurrent reader may have claimed this ID during decryption.
        try:
            atomic_write(marker, b"")
        except FileExistsError:
            if not history:
                continue
        letters.append(Letter(item.sender, text))
    return letters, failed


def display_text(text: str) -> str:
    """Keep readable Unicode, escaping terminal control and directional formatting codes."""
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in text)
