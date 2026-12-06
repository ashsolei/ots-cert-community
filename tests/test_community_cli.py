import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from round4.flat import Profile, verify


ROOT = Path(__file__).resolve().parents[1]


class CommunityCliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.wallet = self.root / "wallet.sqlite"
        self.pk = self.root / "public.key"
        self.message = self.root / "artifact.bin"
        self.signature = self.root / "detached.sig"
        self.cli(0, "keygen", "--wallet", self.wallet, "--public-key", self.pk)

    def cli(self, expected, *args):
        result = subprocess.run(
            [sys.executable, "-m", "otscert", *args],
            cwd=ROOT, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, expected, msg=f"{result.args}: {result.stderr!r}")

    def sign(self, expected, destination):
        self.cli(expected, "sign", "--wallet", self.wallet, "--message", self.message,
                 "--signature", destination)

    def verify_cli(self, expected):
        self.cli(expected, "verify", "--public-key", self.pk, "--message", self.message,
                 "--signature", self.signature)

    def test_round_trip_and_spent_wallet_export(self):
        artifact = b"\xff\x00artifact\r\n"
        self.message.write_bytes(artifact)
        public_key = self.pk.read_bytes()
        self.assertEqual(len(public_key), 32)
        self.sign(0, self.signature)
        signature = self.signature.read_bytes()
        self.assertEqual(len(signature), 1696)
        self.assertTrue(verify(Profile.ADJUSTED, public_key, artifact, signature))
        self.verify_cli(0)

        self.message.write_bytes(artifact.replace(b"\r\n", b"\n"))
        self.verify_cli(1)
        self.sign(2, self.root / "second.sig")
        self.message.unlink()
        self.verify_cli(2)

        exported = self.root / "exported.key"
        self.cli(0, "public-key", "--wallet", self.wallet, "--out", exported)
        self.assertEqual(exported.read_bytes(), public_key)

    def test_existing_signature_destination_preserves_file_and_unspent_key(self):
        self.message.write_bytes(b"")
        occupied = self.root / "existing.sig"
        sentinel = b"existing output\x00"
        occupied.write_bytes(sentinel)
        self.sign(2, occupied)
        self.assertEqual(occupied.read_bytes(), sentinel)

        self.sign(0, self.signature)
        self.verify_cli(0)
