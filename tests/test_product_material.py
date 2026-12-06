import unittest

from otscert import material
from round4.flat import Profile, verify


class ProductMaterialTest(unittest.TestCase):
    def test_fresh_keys_sign_independently_for_the_adjusted_verifier(self):
        first_pk, first_material = material.new()
        second_pk, second_material = material.new()
        self.assertNotEqual(first_pk, second_pk)
        self.assertNotEqual(first_material, second_material)

        for pk, encoded, other_pk, message in (
            (first_pk, first_material, second_pk, b""),
            (second_pk, second_material, first_pk, b"\x00artifact\xff\n"),
        ):
            with self.subTest(message=message):
                self.assertIsInstance(pk, bytes)
                self.assertEqual(len(pk), 32)
                self.assertIsInstance(encoded, bytes)
                key = material.restore(encoded, pk)
                signature = key.sign(message)
                self.assertIsInstance(signature, bytes)
                self.assertEqual(len(signature), 1696)
                self.assertTrue(verify(Profile.ADJUSTED, pk, message, signature))
                self.assertFalse(verify(Profile.ADJUSTED, other_pk, message, signature))
                with self.assertRaises(ValueError):
                    key.sign(message)

    def test_restore_refuses_malformed_material(self):
        pk, encoded = material.new()
        for label, bad in (
            ("empty", b""),
            ("truncated", encoded[:-1]),
            ("extended", encoded + b"\x00"),
            ("first byte changed", bytes([encoded[0] ^ 1]) + encoded[1:]),
            ("last byte changed", encoded[:-1] + bytes([encoded[-1] ^ 1])),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                material.restore(bad, pk)

    def test_restore_refuses_wrong_expected_public_key(self):
        pk, encoded = material.new()
        other_pk, _ = material.new()
        for label, bad in (
            ("another key", other_pk),
            ("single bit changed", pk[:-1] + bytes([pk[-1] ^ 1])),
            ("truncated", pk[:-1]),
            ("extended", pk + b"\x00"),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                material.restore(encoded, bad)
