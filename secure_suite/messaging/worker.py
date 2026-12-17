"""A queued, single-threaded sender. Each job uses its own content key and cipher."""

from concurrent.futures import Future, ThreadPoolExecutor

from Crypto.PublicKey.RSA import RsaKey

from .messages import Envelope, seal_message


class EncryptionWorker:
    def __init__(self) -> None:
        self._pool: ThreadPoolExecutor | None = None

    def __enter__(self) -> "EncryptionWorker":
        if self._pool is not None:
            raise RuntimeError("Create a new encryption worker for each context.")
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="encryption")
        return self

    def submit(
        self, text: str, sender: str, recipient: str, recipient_public_key: RsaKey,
        pinned_fingerprint: str,
    ) -> Future[Envelope]:
        if self._pool is None:
            raise RuntimeError("Enter the encryption worker context before submitting.")
        return self._pool.submit(
            seal_message, text, sender, recipient, recipient_public_key, pinned_fingerprint
        )

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=True)
