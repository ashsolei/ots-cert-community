import itertools
import unittest
from collections import Counter
from hashlib import sha256

from round4.tree_codec import TreeSpace, _mask_counts, levels_for_digest


def frontier(values):
    """Direct traversal: stop at a leaf or an entirely zero interval."""
    if len(values) == 1 or not any(values):
        return 1
    half = len(values) // 2
    return frontier(values[:half]) + frontier(values[half:])


def order_key(values):
    def support_key(v):
        group = (sum(x != 0 for x in v), frontier(v))
        if len(v) == 1:
            return (group,)
        mid = len(v) // 2
        return group, support_key(v[:mid]), support_key(v[mid:])
    return support_key(values), tuple(x for x in values if x)


class TreeCodecTests(unittest.TestCase):
    def test_exact_order_against_exhaustive_small_vectors(self):
        for n, max_level in ((1, 4), (4, 3), (8, 1)):
            for anchored in (False, True):
                for budget in {1, max(1, n - 1), n}:
                    by_sum = [[] for _ in range((n - anchored) * max_level + 1)]
                    for v in itertools.product(range(max_level + 1), repeat=n):
                        if (not anchored or v[0] == 1) and frontier(v) <= budget:
                            by_sum[sum(v) - anchored].append(v)
                    for s, vectors in enumerate(by_sum):
                        space = TreeSpace(s, anchored, n, max_level, budget)
                        self.assertEqual(len(vectors), space.capacity)
                        for i, v in enumerate(sorted(vectors, key=order_key)):
                            self.assertEqual(space.unrank(i), v)
                            self.assertEqual(space.rank(v), i)

    def test_16_leaf_patterns_by_direct_enumeration(self):
        # 65,536 unrestricted patterns; exactly 32,768 include leaf zero.
        n = 16
        intervals = [(2**width - 1) << start for width in (2, 4, 8, 16)
                     for start in range(0, n, width)]
        all_masks, anchored = Counter(), Counter()
        for mask in range(2**n):
            blocks = n - sum(mask & interval == 0 for interval in intervals)
            group = mask.bit_count(), blocks
            all_masks[group] += 1
            if mask & 1:
                anchored[group] += 1
        self.assertEqual(sum(anchored.values()), 32768)
        self.assertEqual(all_masks, _mask_counts(n, False))
        self.assertEqual(anchored, _mask_counts(n, True))

    def test_thresholds(self):
        for anchored, free_sum, below, at in (
            (False, 528,
             111221609374920955486292958071948868041256676744694224133196928162870462892224,
             119184378626645602873582067448357441830559316531634904348661652130571296742196),
            (True, 574,
             111976144606174134808979745522580847455152715567537112859274046640720876295565,
             118269454912203059405700751287943602041389098956714207889029298844939476532689),
        ):
            self.assertEqual(TreeSpace(free_sum - 1, anchored).capacity, below)
            self.assertLess(below, 2**256)
            self.assertEqual(TreeSpace(free_sum, anchored).capacity, at)
            self.assertGreaterEqual(at, 2**256)
            self.assertLess(TreeSpace(free_sum, anchored, max_blocks=55).capacity, 2**256)

    def test_profiles_and_digest_rank(self):
        for anchored, free_sum in ((False, 528), (True, 574)):
            space = TreeSpace(free_sum, anchored)
            indices = [0, 1, 32768, 2**255, 2**256 - 2, 2**256 - 1]
            indices += [int.from_bytes(sha256(bytes([i])).digest(), "big") for i in range(64)]
            for d in indices:
                v = levels_for_digest(d.to_bytes(32, "big"), anchored)
                self.assertIsInstance(v, tuple)
                self.assertEqual(len(v), 64)
                self.assertTrue(all(0 <= x <= 31 for x in v))
                self.assertEqual(sum(v), free_sum + anchored)
                if anchored:
                    self.assertEqual(v[0], 1)
                self.assertLessEqual(frontier(v), 56)
                self.assertEqual(space.rank(v), d * space.capacity >> 256)
            self.assertEqual(space.rank(space.unrank(space.capacity - 1)), space.capacity - 1)

    def test_fixed_reconstruction_vectors(self):
        digest = sha256(b"round4-tree-levels").digest()
        self.assertEqual(bytes(levels_for_digest(digest, False)).hex(),
                         "050209170000170e05040a0e031e0e04000000000000000005090602000d0607"
                         "071209040a1a15091302120003130507030705001a0e0002181e040700010f05")
        self.assertEqual(bytes(levels_for_digest(digest, True)).hex(),
                         "0102000002181103000000001a17050e010108140000000c1009061100000000"
                         "0212000b160c1902020202050808140b0a1c091a111c06140d070d1202120102")

    def test_reject_out_of_space(self):
        for digest in (b"", bytes(31), bytes(33), "x" * 32):
            with self.assertRaises(ValueError):
                levels_for_digest(digest, False)
        s = TreeSpace(2, True, 4, 3, 3)
        for rank in (-1, s.capacity):
            with self.assertRaises(ValueError):
                s.unrank(rank)
        for levels in ((0, 1, 2, 0), (1, 1, 0, 0), (1, 0, 2, 0), (1, 0, 3, -1)):
            with self.assertRaises(ValueError):
                s.rank(levels)
        self.assertEqual(TreeSpace(10**7, True, 4, 3, 4).capacity, 0)


if __name__ == "__main__":
    unittest.main()
