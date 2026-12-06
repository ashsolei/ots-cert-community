import copy
import hashlib
import itertools
import json
import pickle
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from round4 import flat
from round4.flat import Profile, VerifyWork, generate, verify
from round4.levels import capacity, levels, unrank
from tools.flat_vectors import vectors


FIXTURES = json.loads(Path(__file__).with_name("flat_vectors.json").read_text())
MESSAGE = bytes.fromhex(FIXTURES["message"])


def fixture_key(profile):
    indices = itertools.count()
    return flat._generate(profile, lambda n: bytes([next(indices)]) * n)


class LevelsTest(unittest.TestCase):
    def test_every_small_lexicographic_rank(self):
        bound = 3
        n = 5
        for s in range(n * bound + 1):
            seq = [v for v in itertools.product(range(bound + 1), repeat=n) if sum(v) == s]
            self.assertEqual(len(seq), capacity(n, bound, s))
            self.assertEqual(seq, [unrank(i, n, bound, s) for i in range(len(seq))])

    def test_digest_extremes(self):
        for n, bound, s in (Profile.HINT.params, Profile.ADJUSTED.params):
            self.assertGreaterEqual(capacity(n, bound, s), 2**256)
            samples = [levels(x.to_bytes(32, "big"), n, bound, s)
                       for x in (0, 1, 2**255, 2**256-2, 2**256-1)]
            self.assertEqual(samples, sorted(set(samples)))
            for v in samples:
                self.assertEqual((len(v), sum(v)), (n, s))
                self.assertTrue(all(0 <= e <= bound for e in v))


class FlatTest(unittest.TestCase):
    def test_independent_known_answers(self):
        self.assertEqual(FIXTURES, vectors())
        for p in Profile:
            with self.subTest(p=p):
                v = FIXTURES["profiles"][p.name]
                k = fixture_key(p)
                self.assertEqual(k.public_key.hex(), v["pk"])
                self.assertEqual(k.sign(MESSAGE).hex(), v["signature"])
                self.assertTrue(verify(p, k.public_key, MESSAGE, bytes.fromhex(v["signature"])))

    def test_lengths_and_actual_sha_calls(self):
        for p, size, calls in ((Profile.PLAIN, 1696, 724), (Profile.EXPLICIT, 1728, 724),
                               (Profile.HINT, 1697, 724), (Profile.ADJUSTED, 1696, 710)):
            k = generate(p)
            sig = k.sign(b"")
            self.assertEqual(len(sig), size)
            with patch.object(flat, "sha256", wraps=hashlib.sha256) as counted:
                self.assertTrue(verify(p, k.public_key, b"", sig))
                self.assertEqual(counted.call_count, calls)

    def test_recovered_forms_agree(self):
        k = fixture_key(Profile.HINT)
        sig = k.sign(MESSAGE)
        self.assertEqual(sig[1:], fixture_key(Profile.SEARCH).sign(MESSAGE))
        work = VerifyWork()
        self.assertTrue(verify(Profile.SEARCH, k.public_key, MESSAGE, sig[1:], work=work))
        self.assertEqual(work.hypotheses, sig[0] + 1)

    def test_reject_altered_inputs_without_exceptions(self):
        for p in Profile:
            with self.subTest(p=p):
                k = fixture_key(p)
                sig, pk = k.sign(MESSAGE), k.public_key
                altered = bytes([sig[0] ^ 1]) + sig[1:]
                for bad_sig in (b"", sig[:-1], sig + b"\0", altered, sig[:-1] + bytes([sig[-1]^1])):
                    self.assertFalse(verify(p, pk, MESSAGE, bad_sig))
                for bad_key in (pk[:-1], pk+b"x", bytes([pk[0]^1])+pk[1:]):
                    self.assertFalse(verify(p, bad_key, MESSAGE, sig))
                self.assertFalse(verify(p, pk, MESSAGE + b"\0", sig))
                self.assertFalse(verify(p, pk, bytearray(MESSAGE), sig))

    def test_reject_wrong_profile_and_depth(self):
        pk = bytes.fromhex(FIXTURES["profiles"]["HINT"]["pk"])
        sig = bytes.fromhex(FIXTURES["profiles"]["HINT"]["signature"])
        for p in (Profile.PLAIN, Profile.ADJUSTED):
            self.assertFalse(verify(p, pk, MESSAGE, sig[1:]))
        for bad in range(32):
            if bad != sig[0]:
                self.assertFalse(verify(Profile.HINT, pk, MESSAGE, bytes([bad])+sig[1:]))
        for bad in (32, 255):
            with patch.object(flat, "sha256", side_effect=AssertionError):
                self.assertFalse(verify(Profile.HINT, pk, MESSAGE, bytes([bad])+sig[1:]))

    def test_first_depth_match_does_not_authenticate(self):
        v = FIXTURES["profiles"]["HINT"]
        pk, sig = bytes.fromhex(v["pk"]), bytes.fromhex(v["signature"])
        bad = sig[:-1] + bytes([sig[-1]^1])  # Leaves first point, depth and digest unchanged.
        for p, wire in ((Profile.HINT, bad), (Profile.SEARCH, bad[1:])):
            work = VerifyWork()
            self.assertFalse(verify(p, pk, MESSAGE, wire, work=work))
            self.assertGreaterEqual(work.key_checks, 1)
            self.assertEqual(work.hypotheses, 1 if p is Profile.HINT else 32)

    def test_real_endpoint_depths(self):
        # Choose reproducible messages on the fixture key, not multiple uses
        # of a live random key. Each fixture instance signs exactly once.
        v = FIXTURES["profiles"]["HINT"]
        pk, u = bytes.fromhex(v["pk"]), bytes.fromhex(v["salt"])
        p = Profile.HINT
        wanted = {0, 31}
        for i in range(1024):
            msg = i.to_bytes(2, "big")
            e = levels(flat._digest(p.prefix, pk, u, msg), *p.params)[0]
            if e not in wanted:
                continue
            sig = fixture_key(p).sign(msg)
            self.assertEqual(sig[0], e)
            self.assertTrue(verify(p, pk, msg, sig))
            if e == 0:
                self.assertEqual(sig[1:33], u)
            work = VerifyWork()
            self.assertTrue(verify(Profile.SEARCH, pk, msg, sig[1:], work=work))
            self.assertEqual(work.hypotheses, e+1)
            wanted.remove(e)
            if not wanted:
                break
        self.assertFalse(wanted)

    def test_symbolic_position_binding(self):
        # A free term is represented by the list of edge tags applied to a seed.
        # Exercise the production walker with concatenation in place of SHA-256.
        tags = tuple(bytes([j]) for j in range(31))
        class Term(bytes):
            def digest(self):
                return self[1:] + self[:1]
        with patch.object(flat, "sha256", Term):
            for real, claimed in itertools.product(range(32), repeat=2):
                point = bytes(range(31-real))
                end = flat._walk(tags, point, 31-claimed, 31)
                self.assertEqual(end == bytes(range(31)), real == claimed)

    def test_atomic_consumption(self):
        k = generate(Profile.HINT)
        for duplicate in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(TypeError):
                duplicate(k)
        def sign(i):
            try:
                return k.sign(bytes([i]))
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(s is not None for s in pool.map(sign, range(16))), 1)

    def test_failure_does_not_restore_key(self):
        k = generate(Profile.EXPLICIT)
        with patch.object(flat, "_digest", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            k.sign(MESSAGE)
        with self.assertRaises(ValueError):
            k.sign(MESSAGE)
