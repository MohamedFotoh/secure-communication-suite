"""Local private storage for a single operating-system user."""

import os
from pathlib import Path
import stat
import tempfile


def private_directory(path: Path) -> Path:
    """Create a dedicated directory or require an existing, owner-only one."""
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Expected a directory without a symbolic link.")
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise PermissionError(f"Use a private, owner-only data directory: {path}")
    return path


def private_file(path: Path) -> Path:
    """Create an empty database file securely or check its ownership before reuse."""
    path = Path(path)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Expected a regular private file.")
        if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise PermissionError(f"Use a private, owner-only file: {path}")
    else:
        os.close(descriptor)
    return path


def atomic_write(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Publish a complete, owner-only file. New vaults and backups cannot clobber data."""
    path = Path(path)
    fd, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
