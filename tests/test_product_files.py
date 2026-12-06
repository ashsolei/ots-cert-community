import errno
import multiprocessing
import os
import resource
import signal
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from otscert.core import MAX_MESSAGE
from otscert.files import read_limited, write_new


def _reject_oversize_stream(path, limit):
    try:
        read_limited(path, limit)
    except ValueError:
        return
    raise AssertionError("accepted an oversized stream")


def _interrupt_file_write(path):
    # Real short write followed by EFBIG/SIGXFSZ; no mocked publication steps.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    try:
        write_new(path, bytes(65536))
    except OSError as exc:
        if exc.errno == errno.EFBIG:
            return
        raise
    raise AssertionError("reported success despite the file size limit")


class ProductFilesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def child_exitcode(self, target, *args):
        child = multiprocessing.get_context("spawn").Process(target=target, args=args)
        child.start()
        try:
            child.join(timeout=10)
            self.assertFalse(child.is_alive(), f"{target.__name__} did not finish")
            return child.exitcode
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()

    def test_read_limited_preserves_exact_bytes_at_boundaries(self):
        path = self.root / "artifact"
        for limit in (0, 32, 1696, MAX_MESSAGE):
            pattern = bytes(range(256))
            data = (pattern * (limit // 256 + 1))[:limit]
            for content in (data[:-1], data):
                with self.subTest(limit=limit, size=len(content)):
                    path.write_bytes(content)
                    result = read_limited(path, limit)
                    self.assertIsInstance(result, bytes)
                    self.assertEqual(result, content)
            with self.subTest(limit=limit, size=limit + 1):
                path.write_bytes(data + b"\x00")
                with self.assertRaises(ValueError):
                    read_limited(path, limit)

    def test_bounded_read_does_not_wait_for_eof_after_limit_plus_one(self):
        fifo = self.root / "stream"
        os.mkfifo(fifo)
        # Keep the writer open: reading to EOF before checking size would hang.
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb"), fifo.open("wb", buffering=0) as writer:
            writer.write(bytes(33))
            self.assertEqual(self.child_exitcode(_reject_oversize_stream, fifo, 32), 0)

    def test_existing_file_is_not_overwritten(self):
        path = self.root / "signature"
        path.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            write_new(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"original")

    def test_existing_and_dangling_symlinks_are_not_replaced_or_followed(self):
        for dangling in (False, True):
            with self.subTest(dangling=dangling):
                target = self.root / f"target-{dangling}"
                link = self.root / f"link-{dangling}"
                if not dangling:
                    target.write_bytes(b"original")
                link.symlink_to(target.name)
                with self.assertRaises(FileExistsError):
                    write_new(link, b"replacement")
                self.assertEqual(os.readlink(link), target.name)
                if dangling:
                    self.assertFalse(os.path.lexists(target))
                else:
                    self.assertEqual(target.read_bytes(), b"original")

    def test_racing_threads_publish_only_one_complete_payload(self):
        path = self.root / "signature"
        writers = 8
        ready = Barrier(writers)
        payloads = [bytes([i]) * 65536 for i in range(writers)]

        def publish(data):
            ready.wait(timeout=10)
            try:
                write_new(path, data)
            except FileExistsError:
                # Read as soon as the name exists, while other writers are active.
                return path.read_bytes()
            return None

        with ThreadPoolExecutor(max_workers=writers) as pool:
            snapshots = list(pool.map(publish, payloads))
        winners = [data for data, seen in zip(payloads, snapshots) if seen is None]
        self.assertEqual(len(winners), 1)
        for seen in snapshots:
            if seen is not None:
                self.assertEqual(seen, winners[0])
        self.assertEqual(path.read_bytes(), winners[0])

    def test_interrupted_write_never_publishes_partial_file(self):
        path = self.root / "signature"
        self.assertIn(self.child_exitcode(_interrupt_file_write, path), (0, -signal.SIGXFSZ))
        self.assertFalse(os.path.lexists(path))
        write_new(path, b"complete")
        self.assertEqual(path.read_bytes(), b"complete")


if __name__ == "__main__":
    unittest.main()
