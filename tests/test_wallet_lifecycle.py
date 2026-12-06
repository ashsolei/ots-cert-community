import os
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from otscert import wallet
from otscert.core import verify


class WalletLifecycleTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "wallet.db"

    def test_opening_missing_wallet_does_not_create_it(self):
        for operation, args in ((wallet.public_key, ()), (wallet.sign, (b"message",))):
            with self.subTest(operation=operation.__name__):
                with self.assertRaises((OSError, sqlite3.Error, ValueError)):
                    operation(self.path, *args)
                self.assertFalse(self.path.exists())

    def test_create_refuses_existing_file_without_changing_it(self):
        for contents in (b"", b"not a wallet\xff"):
            with self.subTest(contents=contents):
                self.path.write_bytes(contents)
                with self.assertRaises((OSError, sqlite3.Error, ValueError)):
                    wallet.create(self.path)
                self.assertEqual(self.path.read_bytes(), contents)

    def test_duplicate_creation_preserves_wallet_and_spent_state(self):
        pk = wallet.create(self.path)
        with self.assertRaises((OSError, sqlite3.Error, ValueError)):
            wallet.create(self.path)
        self.assertTrue(verify(pk, b"", wallet.sign(self.path, b"")))

        with self.assertRaises((OSError, sqlite3.Error, ValueError)):
            wallet.create(self.path)
        self.assertEqual(wallet.public_key(self.path), pk)
        with self.assertRaises((ValueError, RuntimeError, PermissionError)):
            wallet.sign(self.path, b"second")

    def test_creation_is_private_even_with_permissive_umask(self):
        previous = os.umask(0)
        try:
            wallet.create(self.path)
        finally:
            os.umask(previous)
        self.assertEqual(self.path.stat().st_mode & 0o077, 0)

    def test_spent_state_and_public_key_survive_reopening_in_another_process(self):
        pk = wallet.create(self.path)
        self.assertIsInstance(pk, bytes)
        self.assertEqual(len(pk), 32)
        self.assertEqual(wallet.public_key(self.path), pk)
        message = b"\x00artifact\xff\r\n"

        # A fresh interpreter has neither the original key nor any cached state.
        signer = (
            "import sys\n"
            "from otscert import wallet\n"
            "sys.stdout.buffer.write(wallet.sign(sys.argv[1], sys.stdin.buffer.read()))"
        )
        result = subprocess.run(
            [sys.executable, "-c", signer, str(self.path)],
            cwd=Path(__file__).resolve().parents[1],
            input=message, stdout=subprocess.PIPE, check=True, timeout=30,
        )
        self.assertEqual(len(result.stdout), 1696)
        self.assertTrue(verify(pk, message, result.stdout))
        with self.assertRaises((ValueError, RuntimeError, PermissionError)):
            wallet.sign(self.path, b"another artifact")
        self.assertEqual(wallet.public_key(self.path), pk)

    def test_input_validation_precedes_consumption(self):
        pk = wallet.create(self.path)
        at_limit = bytes(1 << 20)
        invalid = ("text", bytearray(b"mutable"), memoryview(b"view"), None, at_limit + b"x")
        for message in invalid:
            with self.subTest(message_type=type(message).__name__):
                with self.assertRaises((TypeError, ValueError)):
                    wallet.sign(self.path, message)

        # All invalid calls left the same wallet usable; the limit is inclusive.
        self.assertTrue(verify(pk, at_limit, wallet.sign(self.path, at_limit)))
