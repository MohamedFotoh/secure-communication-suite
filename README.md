# Secure Communication Suite

A Python messaging app that demonstrates encrypted delivery between two local accounts. Alice verifies Bob’s key before sending. Bob can read earlier messages after changing his key, and the relay stores only one copy when a sender retries a delivery.

## Quick start on macOS

Open the project folder in Terminal and run

```bash
bash Run.command
```

The launcher creates an isolated environment and installs the required libraries on first use. Use Python 3.12 or 3.13.

| Option | What it does |
| --- | --- |
| 1 | Run the Alice and Bob demo with temporary accounts |
| 2 | Run the 58 automated tests |
| 3 | Register a practice account |
| 4 | Sign in to verify contacts, send messages and read the inbox |
| 5 | Quit |

## Manual setup

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m secure_suite demo
.venv/bin/python -m unittest discover -s tests -v
```

The [setup guide](README.txt) includes Windows instructions and a step-by-step messaging exercise. The [test results](Test%20Results.txt) cover Python 3.12 and 3.13 on macOS.

## How messages travel

1. The client checks the recipient’s public key against a fingerprint confirmed through a separate channel.
2. AES-256-EAX encrypts the message and its SHA-256 digest with a fresh key. RSA-OAEP wraps that key for the recipient.
3. A local HTTPS relay checks the sender’s session and stores the envelope in SQLite.
4. The recipient unlocks a private key and verifies the envelope before displaying its text.

This classroom prototype uses a trusted computer and a loopback TLS 1.3 server. The relay sees routing metadata and establishes sender identity. Use practice credentials and keep vaults and backups private.

## Documentation

- [Project report (PDF)](docs/Secure%20Communication%20Suite%20-%20Report.pdf)
- [Editable report (Word)](docs/Secure%20Communication%20Suite%20-%20Report.docx)
- [Presentation and speaker notes](docs/Secure%20Communication%20Suite%20-%20Presentation.pptx)
