import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from otscert import core, wallet
from round4 import flat


ONE_MIB = 1 << 20
PROFILE = flat.Profile.ADJUSTED


class ProductBoundariesTest(unittest.TestCase):
    def test_wallet_and_product_accept_empty_and_one_mib_artifacts(self):
        for size in (0, ONE_MIB):
            with self.subTest(size=size), TemporaryDirectory() as directory:
                path = Path(directory) / "wallet.db"
                pk = wallet.create(path)
                artifact = bytes(range(256)) * (size // 256)
                signature = wallet.sign(path, artifact)
                self.assertTrue(core.verify(pk, artifact, signature))
                self.assertTrue(flat.verify(PROFILE, pk, artifact, signature))

    def test_one_byte_over_limit_refused_without_spending_wallet(self):
        oversized = b"x" * (ONE_MIB + 1)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "wallet.db"
            pk = wallet.create(path)
            with self.assertRaises(ValueError):
                wallet.sign(path, oversized)
            valid = b"retry"
            self.assertTrue(core.verify(pk, valid, wallet.sign(path, valid)))

        # A genuine signature isolates the product's size check from a mismatch.
        key = flat.generate(PROFILE)
        signature = key.sign(oversized)
        self.assertTrue(flat.verify(PROFILE, key.public_key, oversized, signature))
        self.assertFalse(core.verify(key.public_key, oversized, signature))

    def test_product_and_round4_interoperate_on_exact_bytes(self):
        artifact = b"first\r\nsecond\x00third\xff"
        with TemporaryDirectory() as directory:
            path = Path(directory) / "wallet.db"
            pk = wallet.create(path)
            signature = wallet.sign(path, artifact)
        self.assertTrue(flat.verify(PROFILE, pk, artifact, signature))

        key = flat.generate(PROFILE)
        signature = key.sign(artifact)
        self.assertTrue(core.verify(key.public_key, artifact, signature))
        for altered in (artifact.replace(b"\r\n", b"\n"), artifact.replace(b"\x00", b""),
                        artifact.split(b"\x00")[0], sha256(artifact).digest()):
            with self.subTest(altered=altered):
                self.assertFalse(core.verify(key.public_key, altered, signature))
