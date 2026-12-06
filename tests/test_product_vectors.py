import unittest

from otscert.core import verify
from tests.support import MESSAGE, VECTORS, key_and_signature


class ProductVectorTest(unittest.TestCase):
    def test_adjusted_accepts_exact_artifact_bytes(self):
        pk, signature = key_and_signature("ADJUSTED")
        self.assertEqual(MESSAGE, b"\x00Certifikat\xff\n")
        self.assertEqual((len(pk), len(signature)), (32, 1696))
        self.assertIs(verify(pk, MESSAGE, signature), True)

    def test_other_profiles_rejected_with_their_own_keys(self):
        # PLAIN and SEARCH cannot be distinguished from ADJUSTED by length alone.
        sizes = {"PLAIN": 1696, "SEARCH": 1696, "EXPLICIT": 1728, "HINT": 1697}
        self.assertEqual(VECTORS["profiles"].keys() - {"ADJUSTED"}, sizes.keys())
        for profile, size in sizes.items():
            with self.subTest(profile=profile):
                pk, signature = key_and_signature(profile)
                self.assertEqual(len(signature), size)
                self.assertIs(verify(pk, MESSAGE, signature), False)

    def test_tampered_message_rejected(self):
        pk, signature = key_and_signature("ADJUSTED")
        for altered in (MESSAGE[1:], MESSAGE[:-1], MESSAGE.replace(b"\xff", b"\xfe")):
            with self.subTest(message=altered):
                self.assertIs(verify(pk, altered, signature), False)

    def test_malformed_public_key_rejected(self):
        pk, signature = key_and_signature("ADJUSTED")
        for malformed in (b"", pk[:-1], pk + b"\x00"):
            with self.subTest(key_length=len(malformed)):
                self.assertIs(verify(malformed, MESSAGE, signature), False)
