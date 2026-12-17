"""One complete exchange using disposable credentials and two local HTTPS clients."""

from dataclasses import replace
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from .auth.authentication import AuthenticationError
from .keys.profiles import profile, register_account, rotate_key
from .messaging.mailbox import Letter, display_text, receive, send
from .messaging.messages import KeyPinError, MessageError, open_message
from .network.transport import RelayClient, local_relay


def demo(text: str = "Meet at 10", show_envelope: bool = False) -> None:
    with (
        TemporaryDirectory(prefix="secure-suite-") as folder,
        local_relay(Path(folder) / "relay.sqlite3") as alice_client,
    ):
        bob_client = RelayClient(alice_client.host, alice_client.port, alice_client.context)
        root = Path(folder)
        alice, bob = profile(root, "alice"), profile(root, "bob")
        alice_password = secrets.token_urlsafe(24)
        bob_password = secrets.token_urlsafe(24)
        bob_passphrase = secrets.token_urlsafe(24)
        print("1/6  Local HTTPS relay ready. Generating Alice and Bob’s RSA keys…", flush=True)
        register_account(alice_client, alice, "alice", alice_password, secrets.token_urlsafe(24))
        original_key_id = register_account(bob_client, bob, "bob", bob_password, bob_passphrase)
        alice_token = alice_client.login("alice", alice_password)
        bob_token = bob_client.login("bob", bob_password)

        # Bob supplies his fingerprint directly, independently of the directory.
        alice.confirm("bob", alice_client.lookup(alice_token, "bob"), original_key_id)
        first = send(alice_client, alice_token, alice, "bob", text)
        print("2/6  Both signed in. Alice checked Bob’s fingerprint and sent an encrypted message.")
        if show_envelope:
            print(first.to_json())
        if alice_client.post(alice_token, first) or bob_client.inbox(bob_token) != [first]:
            raise RuntimeError("An identical retry was stored twice.")
        expected = Letter("alice", text)
        if receive(bob_client, bob_token, bob, bob_passphrase) != ([expected], 0):
            raise RuntimeError("Original message did not round-trip.")
        print("3/6  One stored copy after a retry. Bob read:", display_text(text))
        if receive(bob_client, bob_token, profile(root, "bob"), bob_passphrase) != ([], 0):
            raise RuntimeError("Duplicate inbox display.")

        changed = bytes([first.ciphertext[0] ^ 1]) + first.ciphertext[1:]
        try:
            private = bob.unlock(first.key_id, bob_passphrase)
            open_message(replace(first, ciphertext=changed), "bob", private)
        except MessageError:
            print("4/6  Bob rejected a modified copy before showing its contents.")
        else:
            raise RuntimeError("Modified ciphertext was accepted.")

        new_key_id = rotate_key(bob_client, bob, bob_token, bob_password, bob_passphrase)
        try:
            send(alice_client, alice_token, alice, "bob", text)
        except KeyPinError:
            print("5/6  Bob rotated his key. Alice blocked the unverified replacement.")
        else:
            raise RuntimeError("An unconfirmed key was accepted.")
        alice.confirm("bob", alice_client.lookup(alice_token, "bob"), new_key_id)
        second = send(alice_client, alice_token, alice, "bob", text)
        if second.key_id != new_key_id or first.key_id == second.key_id:
            raise RuntimeError("Incorrect key after rotation.")
        if receive(bob_client, bob_token, bob, bob_passphrase, history=True) != ([expected, expected], 0):
            raise RuntimeError("Could not open both messages after rotation.")
        print("6/6  Alice confirmed the new fingerprint. Bob read both old and new messages.")
        for client, token in ((alice_client, alice_token), (bob_client, bob_token)):
            client.logout(token)
            try:
                client.inbox(token)
            except AuthenticationError:
                continue
            raise RuntimeError("A revoked session retained access.")
    print("Both sessions revoked. Demo passed.")
