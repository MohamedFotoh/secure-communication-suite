#!/bin/bash
set -e
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname "$0")"
trap 'echo "Setup or the program stopped. See README.txt for help."; read -r -p "Press Return to close. "' ERR

py=.venv/bin/python
interpreter="$py"
if [ ! -x "$py" ]; then
    # Finder may launch Terminal with only the older system Python on PATH.
    interpreter=python3
    for version in 3.13 3.12; do
        if command -v "python$version" >/dev/null; then
            interpreter="python$version"
            break
        fi
        candidate="/Library/Frameworks/Python.framework/Versions/$version/bin/python3"
        if [ -x "$candidate" ]; then
            interpreter="$candidate"
            break
        fi
    done
fi
"$interpreter" - <<'PY'
import hashlib
import sqlite3
import ssl
import sys
print("Using Python", sys.version.split()[0])
if sys.version_info < (3, 11) or not getattr(ssl, "HAS_TLSv1_3", False) or not hasattr(hashlib, "scrypt"):
    sys.exit("Use Python 3.12 or 3.13 with SQLite, TLS 1.3 and scrypt. After upgrading, use a fresh copy.")
PY
if [ ! -x "$py" ]; then
    echo "Creating an isolated environment with Python 3…"
    "$interpreter" -m venv .venv
fi
if ! "$py" - <<'PY'
from importlib.metadata import version
from pathlib import Path
try:
    for requirement in Path("requirements.txt").read_text().splitlines():
        name, wanted = requirement.split("==")
        if version(name) != wanted:
            raise SystemExit(1)
    from Crypto.Cipher import AES
    from cryptography import x509
except ImportError:
    raise SystemExit(1)
PY
then
    echo "Installing the project libraries. This step needs internet access."
    "$py" -m pip install --disable-pip-version-check -r requirements.txt
fi
"$py" -m secure_suite
