# Secure Communication Suite

CSE461 Cryptography and Security project: an end-to-end encrypted messaging application in Python. Alice and Bob exchange messages through a local HTTPS relay that stores only ciphertext.

Step-by-step run instructions (Mac launcher, manual setup, Windows, troubleshooting) are in [README.txt](README.txt).

## Quick start

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m secure_suite            # interactive menu
.venv/bin/python -m secure_suite demo       # Alice and Bob walkthrough
.venv/bin/python -m unittest discover -s tests -v
```

On Windows use `.venv\Scripts\python.exe` in place of `.venv/bin/python`. On a Mac you can also double-click `Run.command`.

## How the specification maps to the code

| Spec module | Implementation | Code |
|---|---|---|
| Block cipher | AES-256 in EAX mode (authenticated encryption, routing header as associated data) | [crypto/block_cipher.py](secure_suite/crypto/block_cipher.py) |
| Public key cryptosystem | RSA-3072 with OAEP (SHA-256) wraps a fresh AES key per message | [crypto/public_key.py](secure_suite/crypto/public_key.py) |
| Hashing | SHA-256 message digest inside the ciphertext, and SHA-256 key fingerprints | [crypto/hashing.py](secure_suite/crypto/hashing.py) |
| Key management | Key generation; scrypt-encrypted private-key vault; fingerprint pinning for distribution; backup; rotation | [keys/](secure_suite/keys/) |
| Authentication | Password-based: salted scrypt verifiers, rate limiting, expiring hashed session tokens | [auth/authentication.py](secure_suite/auth/authentication.py) |
| Internet services security | HTTPS relay over verified TLS 1.3 that stores only encrypted envelopes | [network/](secure_suite/network/) |
| Skeleton `EncryptionWorker` | Queued worker thread; each job gets its own key, nonce and cipher | [messaging/worker.py](secure_suite/messaging/worker.py) |

## Repository layout

```
.
├── README.md                 Overview (this file)
├── README.txt                Detailed run guide
├── Run.command               Mac launcher: sets up .venv and opens the menu
├── requirements.txt          Pinned dependencies (PyCryptodome, cryptography)
├── docs/
│   ├── CSE461 Project Specification.pdf
│   ├── CSE461_Final_Project_Report.docx / .pdf   Final report
│   ├── Secure Communication Suite - Presentation.pptx   Slides and speaker notes
│   └── Test Results.txt      Recorded test runs
├── secure_suite/
│   ├── __main__.py           Command-line menu and commands
│   ├── demo.py               Scripted Alice and Bob exchange
│   ├── crypto/               Primitives
│   │   ├── block_cipher.py   AES-256-EAX
│   │   ├── public_key.py     RSA-3072-OAEP key wrapping and fingerprints
│   │   ├── hashing.py        SHA-256
│   │   └── kdf.py            scrypt key derivation
│   ├── keys/                 Key management
│   │   ├── key_management.py Encrypted key vault, contact pins, backups
│   │   ├── profiles.py       Registration and key rotation
│   │   └── storage.py        Owner-only files and atomic writes
│   ├── auth/
│   │   └── authentication.py Password verification, sessions, key directory
│   ├── messaging/
│   │   ├── messages.py       Envelope format: seal and open
│   │   ├── worker.py         Encryption worker thread
│   │   └── mailbox.py        Client send and receive
│   └── network/              Internet services security
│       ├── tls.py            TLS 1.3 certificate authority and contexts
│       ├── transport.py      HTTPS server and client
│       └── relay.py          Encrypted message store
└── tests/                    unittest suite (58 cases)
```

## How a message is protected

1. Alice confirms Bob's public-key fingerprint through a separate trusted channel.
2. Her client computes SHA-256 over the text, then encrypts digest and text with a fresh AES-256-EAX key. The sender, recipient, message ID and key fingerprint are bound in as associated data.
3. The AES key is wrapped with Bob's RSA-3072 public key (OAEP).
4. The envelope travels over TLS 1.3 to the relay. The relay checks that the sender matches the logged-in session.
5. Bob signs in with his password, then unlocks his private key with a separate vault passphrase. He unwraps the AES key and verifies the tag and the digest before any text is shown.
