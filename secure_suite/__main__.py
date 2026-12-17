"""Run the secure messaging demo or use local accounts over verified HTTPS."""

import argparse
from getpass import getpass
from pathlib import Path
import sqlite3
import subprocess
import sys

from .auth.authentication import AuthenticationError
from .crypto.public_key import fingerprint
from .demo import demo
from .keys.key_management import KeyVault
from .keys.profiles import current_key_id, profile, register_account, rotate_key
from .keys.storage import private_directory
from .messaging.mailbox import display_text, receive, send
from .network.transport import RelayClient, local_relay

DEFAULT_DATA_DIR = Path(".secure_suite")


def _new_secret(label: str) -> str:
    value = getpass(f"{label}: ")
    if value != getpass(f"Confirm {label.lower()}: "):
        raise ValueError("The two entries differ.")
    return value


def _action(service: RelayClient, token: str, vault: KeyVault, action: str) -> None:
    if action == "fingerprint":
        phrase = getpass("Vault passphrase: ")
        private = vault.unlock(current_key_id(service, token), phrase)
        print("Your local fingerprint is", fingerprint(private))
    elif action in ("verify", "check"):
        contact = input("Contact username: ").strip()
        if action == "verify":
            verified = input("Full fingerprint received independently from contact: ").strip()
        published = service.lookup(token, contact)
        if action == "verify":
            vault.confirm(contact, published, verified)
        trusted = vault.trusted_key(contact, published)
        print("Verified fingerprint:", fingerprint(trusted))
    elif action == "send":
        recipient = input("Recipient username: ").strip()
        message = input("Message: ")
        send(service, token, vault, recipient, message)
        print("Encrypted message sent to", recipient)
    elif action in ("inbox", "history"):
        phrase = getpass("Vault passphrase: ")
        letters, failed = receive(service, token, vault, phrase, history=action == "history")
        for letter in letters:
            print(f"From {letter.sender}: {display_text(letter.text)}")
        if failed:
            print(f"Could not open {failed} message(s). Check the passphrase for each key or the message integrity.")
        elif not letters:
            print("No new messages." if action == "inbox" else "No messages.")
    elif action == "rotate":
        password = getpass("Re-enter account password: ")
        phrase = _new_secret("Passphrase for the new private key")
        new_id = rotate_key(service, vault, token, password, phrase)
        print("Key rotated. Share your new fingerprint independently:", new_id)
    elif action == "backup":
        directory = input("Existing backup directory: ").strip()
        if not directory:
            raise ValueError("Choose a backup directory.")
        key_id = current_key_id(service, token)
        saved = vault.backup(key_id, Path(directory).expanduser() / f"{key_id}.vault")
        print("Encrypted backup saved to", saved)
    else:
        print("Choose one of the listed actions.")


def _account(args: argparse.Namespace) -> None:
    if not sys.stdin.isatty():
        raise ValueError("Open an interactive terminal to enter credentials.")
    root = private_directory(args.data_dir.expanduser())
    with local_relay(root / "directory.sqlite3") as service:
        _session(args, root, service)


def _session(args: argparse.Namespace, root: Path, service: RelayClient) -> None:
    if args.command == "register":
        vault = profile(root, args.username)
        password = _new_secret("Account password")
        phrase = _new_secret("Separate vault passphrase")
        print("Creating your encrypted key. This can take a few seconds…", flush=True)
        key_id = register_account(service, vault, args.username, password, phrase)
        print("Registered. Your public key fingerprint is", key_id)
        return

    token = service.login(args.username, getpass("Account password: "))
    try:
        owner = service.resolve(token)
        vault = profile(root, owner)
        print(f"Signed in as {owner}. Session expires in 30 minutes.")
        while True:
            action = input(
                "Choose fingerprint, verify, check, send, inbox, history, rotate, backup or logout > "
            ).strip().lower()
            if action == "logout":
                break
            try:
                _action(service, token, vault, action)
            except AuthenticationError:
                raise
            except (ValueError, FileExistsError, FileNotFoundError) as error:
                print(error)
    finally:
        service.logout(token)
        print("Signed out.")


def _run_tests() -> None:
    project = Path(__file__).resolve().parent.parent
    if not any((project / "tests").glob("test_*.py")):
        print("Tests are missing. Extract the full project and try again.")
        return
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=project,
    )
    if result.returncode:
        print("Tests failed. Review the errors above.")


def _menu() -> None:
    if not sys.stdin.isatty():
        raise ValueError("Open Terminal or use the demo command.")
    while True:
        print("\nSecure Communication Suite")
        print("1  Run the Alice and Bob demo")
        print("2  Run all automated tests")
        print("3  Register a practice account")
        print("4  Sign in to an account")
        print("5  Quit")
        choice = input("Type a number and press Return > ").strip()
        try:
            if choice == "1":
                demo()
            elif choice == "2":
                _run_tests()
            elif choice in ("3", "4"):
                print("Use 1–32 lowercase letters, digits or underscores. Secret typing is hidden.")
                _account(argparse.Namespace(
                    command="register" if choice == "3" else "login",
                    username=input("Username: ").strip(), data_dir=DEFAULT_DATA_DIR,
                ))
            elif choice == "5":
                return
            else:
                print("Choose a number from 1 to 5.")
        except (ValueError, OSError, sqlite3.Error) as error:
            print(error)


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m secure_suite", description=__doc__)
    commands = parser.add_subparsers(dest="command")
    run = commands.add_parser("demo", help="run the Alice and Bob demo with temporary accounts")
    run.add_argument("--message", default="Meet at 10", help="1–65,536 UTF-8 bytes")
    run.add_argument("--show-envelope", action="store_true", help="show the first sealed JSON envelope")
    for name, help_text in (("register", "create a local account"), ("login", "open a local session")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("username")
        command.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR, help="private data folder")
    args = parser.parse_args()
    try:
        if args.command is None:
            _menu()
        elif args.command == "demo":
            demo(args.message, args.show_envelope)
        else:
            _account(args)
    except (EOFError, KeyboardInterrupt):
        parser.exit(130, "\nCancelled.\n")
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
