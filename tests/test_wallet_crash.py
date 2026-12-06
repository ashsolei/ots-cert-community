import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from otscert import wallet


_SIGN_AND_EXIT = """\
import os
import sys
from unittest.mock import patch

from otscert import wallet

# Enter the signer, but exit without returning a signature or running cleanup.
with patch("round4.flat.SigningKey.sign", side_effect=lambda message: os._exit(int(sys.argv[2]))):
    wallet.sign(sys.argv[1], b"first artifact")
"""


class WalletCrashTest(unittest.TestCase):
    def test_exit_during_signing_leaves_wallet_spent(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "wallet.db"
            public_key = wallet.create(path)
            crash_code = 73
            child = subprocess.run(
                [sys.executable, "-B", "-c", _SIGN_AND_EXIT, str(path), str(crash_code)],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30,
            )
            self.assertEqual(child.returncode, crash_code, msg=child.stderr)

            with self.assertRaisesRegex(ValueError, "no unspent key"):
                wallet.sign(path, b"second artifact")
            self.assertEqual(wallet.public_key(path), public_key)
