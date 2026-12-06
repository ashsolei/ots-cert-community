import copy
import pickle
import unittest
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from struct import pack
from threading import Barrier
from unittest.mock import patch

from round4 import tree
from round4.tree_codec import levels_for_digest


def _entropy(i):
    return sha256(b"tree comparison test fixture/" + bytes([i])).digest()


def _fixture_key(anchored):
    blocks = iter(_entropy(i) for i in range(64 if anchored else 65))

    def read(n):
        assert n == 32
        return next(blocks)

    key = tree._generate(anchored, read)
    assert next(blocks, None) is None
    return key


def _reference(anchored, message, fixed_levels=None):
    """Full heap and full chains. No use of the signer's tags, walk or proof plan."""
    header = b"TREE-SALT-OTS-v1\x00" + (b"A" if anchored else b"E")

    def hash_bytes(data):
        return sha256(header + data).digest()

    def interval(node):
        depth = node.bit_length() - 1
        width = 64 >> depth
        return width * (node - 2**depth), width

    heap = [b""] * 128
    chains = []
    for i in range(64):
        points = [_entropy(i)]
        for j in range(31):
            points.append(hash_bytes(pack("BBB", 4, i, j) + points[-1]))
        heap[64 + i] = points[-1]
        chains.append(points)
    for node in range(63, 0, -1):
        first, width = interval(node)
        tag = pack("BBB", 3, width.bit_length() - 1, first)
        heap[node] = hash_bytes(tag + heap[2 * node] + heap[2 * node + 1])
    bound_salt = b"" if anchored else _entropy(64)
    salt = chains[0][30] if anchored else bound_salt
    pk = hash_bytes(b"\x01" + bound_salt + heap[1])
    digest = hash_bytes(b"\x02" + pk + salt + pack(">Q", len(message)) + message)
    levels = levels_for_digest(digest, anchored) if fixed_levels is None else fixed_levels

    # Identify frontier nodes by their parents, then sort by leftmost leaf.
    # This is independent of recursive descent and the verifier's stack fold.
    weight = [0] * 64 + list(levels)
    for node in range(63, 0, -1):
        weight[node] = weight[2 * node] + weight[2 * node + 1]
    frontier = sorted((interval(node)[0], node) for node in range(2, 128)
                      if weight[node // 2] and (node >= 64 or not weight[node]))
    proof = b"".join(chains[i][31 - levels[i]] if weight[node] else heap[node]
                     for i, node in frontier)
    return pk, bound_salt + proof, salt, levels


class TreeTests(unittest.TestCase):
    def test_wire_matches_independent_full_tree(self):
        for anchored in (False, True):
            for message in (b"", b"\xff\x00transcript\0\0"):
                with self.subTest(anchored=anchored, message=message):
                    key = _fixture_key(anchored)
                    pk, expected, salt, levels = _reference(anchored, message)
                    self.assertEqual(len(levels), 64)
                    if anchored:
                        self.assertEqual(levels[0], 1)
                        self.assertEqual(sum(levels[1:]), 574)
                    else:
                        self.assertEqual(sum(levels), 528)
                    self.assertEqual(key.public_key, pk)
                    self.assertEqual(key.sign(message), expected)
                    self.assertEqual(expected[:32], salt)
                    self.assertLessEqual(len(expected), 1792 if anchored else 1824)
                    self.assertTrue(tree.verify(anchored, pk, message, expected))

    def test_maximal_opaque_subtrees_and_level_31(self):
        for anchored, levels in (
                (False, (0,) * 32 + (31,) * 17 + (1,) + (0,) * 14),
                (True, (1,) + (0,) * 31 + (31,) * 18 + (16,) + (0,) * 13)):
            with self.subTest(anchored=anchored):
                pk, proof, _, _ = _reference(anchored, b"frontier", levels)
                key = _fixture_key(anchored)
                with patch.object(tree, "levels_for_digest", return_value=levels):
                    self.assertEqual(key.sign(b"frontier"), proof)
                    self.assertTrue(tree.verify(anchored, pk, b"frontier", proof))
                    self.assertFalse(tree.verify(anchored, pk, b"frontier", proof + bytes(32)))
                    self.assertFalse(tree.verify(anchored, pk, b"frontier", proof[:-32]))

    def test_trusted_key_and_strict_framing(self):
        message = b"\xffdata\0"
        for anchored in (False, True):
            key = tree.generate(anchored)
            pk, sig = key.public_key, key.sign(message)
            other_pk = tree.generate(anchored).public_key
            self.assertNotEqual(other_pk, pk)
            self.assertFalse(tree.verify(anchored, other_pk, message, sig))
            self.assertFalse(tree.verify(not anchored, pk, message, sig))
            self.assertFalse(tree.verify(anchored, pk, message + b"\0", sig))
            for malformed in (pk[:-1], pk + b"\0", b"", None, bytearray(pk)):
                self.assertFalse(tree.verify(anchored, malformed, message, sig))
            for malformed in (sig[:-1], sig + b"\0", sig[:-32], sig + bytes(32),
                              b"", sig[:32], bytes(1856), None, memoryview(sig)):
                self.assertFalse(tree.verify(anchored, pk, message, malformed))
            self.assertFalse(tree.verify(int(anchored), pk, message, sig))
            self.assertFalse(tree.verify(anchored, pk, bytearray(message), sig))
            for offset in range(0, len(sig), 32):
                tampered = bytearray(sig)
                tampered[offset] ^= 0x80
                with self.subTest(anchored=anchored, block=offset // 32):
                    self.assertFalse(tree.verify(anchored, pk, message, bytes(tampered)))

    def test_immutable_public_key_and_single_use(self):
        with self.assertRaises(TypeError):
            tree.generate("explicit")
        for anchored in (False, True):
            key = tree.generate(anchored)
            self.assertIs(type(key.public_key), bytes)
            with self.assertRaises(AttributeError):
                key.public_key = bytes(32)
            for clone in (copy.copy, copy.deepcopy, pickle.dumps):
                with self.assertRaises(TypeError):
                    clone(key)
            with self.assertRaises(TypeError):
                key.sign(bytearray(b"mutable"))
            sig = key.sign(b"")
            self.assertTrue(tree.verify(anchored, key.public_key, b"", sig))
            with self.assertRaises(ValueError):
                key.sign(b"")

    def test_concurrent_signing_has_one_winner(self):
        for anchored in (False, True):
            key = tree.generate(anchored)
            gate = Barrier(4)

            def attempt(message):
                gate.wait(timeout=10)
                try:
                    return tree.verify(anchored, key.public_key, message, key.sign(message))
                except ValueError:
                    return None

            with ThreadPoolExecutor(max_workers=4) as executor:
                results = list(executor.map(attempt, (b"a", b"b", b"c", b"d")))
            self.assertCountEqual(results, [True, None, None, None])

    def test_signing_failure_does_not_restore_key(self):
        key = tree.generate(True)
        with patch.object(tree, "levels_for_digest", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                key.sign(b"first")
        with self.assertRaises(ValueError):
            key.sign(b"retry")


if __name__ == "__main__":
    unittest.main()
