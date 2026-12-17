from concurrent.futures import Future
import unittest

from secure_suite.messaging.messages import KeyPinError, open_message
from secure_suite.crypto.public_key import fingerprint, generate_keypair
from secure_suite.messaging.worker import EncryptionWorker


class WorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = generate_keypair()
        cls.public = cls.private.public_key()
        cls.pin = fingerprint(cls.public)

    def test_context_exit_drains_submitted_jobs_and_preserves_job_association(self):
        texts = ["queued first", "ثانياً", "queued last"]
        worker = EncryptionWorker()
        with worker:
            jobs = [worker.submit(text, "alice", "bob", self.public, self.pin) for text in texts]
        for job in jobs:
            self.assertIsInstance(job, Future)
            self.assertTrue(job.done())
        results = [job.result(timeout=0) for job in jobs]
        self.assertEqual([open_message(e, "bob", self.private) for e in results], texts)
        self.assertEqual(len({e.message_id for e in results}), len(texts))
        self.assertEqual(len({e.nonce for e in results}), len(texts))
        with self.assertRaises(RuntimeError):
            worker.submit("too late", "alice", "bob", self.public, self.pin)

    def test_worker_reports_a_failed_job_and_processes_the_next_one(self):
        changed_pin = ("1" if self.pin[0] == "0" else "0") + self.pin[1:]
        with EncryptionWorker() as worker:
            failed = worker.submit("first", "alice", "bob", self.public, changed_pin)
            succeeded = worker.submit("second", "alice", "bob", self.public, self.pin)
            with self.assertRaises(KeyPinError):
                failed.result(timeout=10)
            self.assertEqual(open_message(succeeded.result(timeout=10), "bob", self.private), "second")


if __name__ == "__main__":
    unittest.main()
