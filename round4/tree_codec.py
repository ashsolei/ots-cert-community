"""Injective 256-bit digest selection for the round-four tree reconstruction.

The leaves are ordered left to right. A positive leaf costs one block; a
maximal all-zero subtree costs one block irrespective of its height. An
explicit salt, when used, is separate from this frontier. Levels are 0..31,
with at most 56 frontier blocks on 64 leaves. The free levels sum to 528
(unanchored) or 574 (anchored). In the latter case leaf 0 is fixed to 1:
the whole vector sums to **575**, not 574.

This is a specified reconstruction, not the unavailable original ordering:

1. Group support masks by (number of positive leaves, frontier blocks), in
   ascending tuple order. Only masks compatible with the anchor are counted.
2. Within each group, recursively order masks by the left child's group
   (same tuple order), then left mask rank, then right mask rank. A nonempty
   parent's and its left child's groups determine the right child's group.
3. For each mask in turn, list assignments to its free positive positions
   left to right in ascending lexicographic order (digits 1..max_level).
4. With W vectors, select rank floor(big_endian_digest * W / 2**256).
   Since W >= 2**256, consecutive digests get distinct ranks; no retry or
   modulo reduction is needed. The map need not use all W vectors.
"""

from bisect import bisect_right
from dataclasses import dataclass
from functools import cache, cached_property


@cache
def _mask_counts(n, anchored):
    """Exact counts at each (positive leaves, frontier blocks) in a subtree."""
    if n == 1:
        return {(1, 1): 1} if anchored else {(0, 1): 1, (1, 1): 1}
    out = {}
    for (i, b), left in _mask_counts(n // 2, anchored).items():
        for (j, c), right in _mask_counts(n // 2, False).items():
            group = (i + j, b + c if i + j else 1)
            out[group] = out.get(group, 0) + left * right
    return dict(sorted(out.items()))


@cache
def _splits(n, anchored, k, blocks):
    """Cumulative mask counts for all compatible left-child groups."""
    ends, groups = [], []
    right_counts = _mask_counts(n // 2, False)
    count = 0
    for (i, b), left in _mask_counts(n // 2, anchored).items():
        right = right_counts.get((k - i, blocks - b), 0)
        if right:
            count += left * right
            ends.append(count)
            groups.append((i, b, right))
    return ends, groups


def _mask_at(n, anchored, k, blocks, index):
    # Bit 0 represents the leftmost leaf. Uniform masks each have rank zero.
    if k == 0:
        return 0
    if k == n:
        return (1 << n) - 1
    ends, groups = _splits(n, anchored, k, blocks)
    g = bisect_right(ends, index)
    i, b, right_count = groups[g]
    left, right = divmod(index - (ends[g - 1] if g else 0), right_count)
    h = n // 2
    return (_mask_at(h, anchored, i, b, left)
            | (_mask_at(h, False, k - i, blocks - b, right) << h))


def _mask_rank(n, anchored, mask):
    if mask == 0:
        return 0, 1, 0
    if mask == (1 << n) - 1:
        return n, n, 0
    h = n // 2
    i, b, left = _mask_rank(h, anchored, mask & ((1 << h) - 1))
    j, c, right = _mask_rank(h, False, mask >> h)
    ends, groups = _splits(n, anchored, i + j, b + c)
    for g, (ki, bi, right_count) in enumerate(groups):
        if (ki, bi) == (i, b):
            start = ends[g - 1] if g else 0
            return i + j, b + c, start + left * right_count + right
    raise AssertionError("support mask absent from its own group")


@dataclass(frozen=True)
class TreeSpace:
    """Exact rank/unrank for a given sum of the free (non-anchor) leaves."""

    free_sum: int
    anchored: bool = False
    leaves: int = 64
    max_level: int = 31
    max_blocks: int = 56

    def __post_init__(self):
        if type(self.anchored) is not bool:
            raise TypeError("anchored must be a bool")
        if self.leaves < 1 or self.leaves & (self.leaves - 1):
            raise ValueError("leaf count must be a positive power of two")
        if self.free_sum < 0 or self.max_level < 1 or self.max_blocks < 1:
            raise ValueError("invalid level, sum or block limit")

    @cached_property
    def _rows(self):
        # rows[p][s+1] = number of p positive digits whose sum is <= s.
        n = self.leaves - self.anchored
        top = min(self.free_sum, n * self.max_level)
        row = (0,) + (1,) * (top + 1)
        rows = [row]
        for _ in range(min(n, top)):
            prefix = [0]
            for s in range(top + 1):
                ways = row[s] - row[max(0, s - self.max_level)]
                prefix.append(prefix[-1] + ways)
            row = tuple(prefix)
            rows.append(row)
        return rows

    @cached_property
    def _groups(self):
        ends, groups = [], []
        s = self.free_sum
        count = 0
        for (k, b), masks in _mask_counts(self.leaves, self.anchored).items():
            p = k - self.anchored
            if b <= self.max_blocks and p <= s <= p * self.max_level:
                row = self._rows[p]
                assignments = row[s + 1] - row[s]
                count += masks * assignments
                ends.append(count)
                groups.append((k, b, assignments))
        return ends, groups

    @property
    def capacity(self):
        ends, _ = self._groups
        return ends[-1] if ends else 0

    def unrank(self, index: int) -> tuple[int, ...]:
        if type(index) is not int or not 0 <= index < self.capacity:
            raise ValueError("rank outside tree space")
        ends, groups = self._groups
        g = bisect_right(ends, index)
        k, blocks, assignments = groups[g]
        mr, cr = divmod(index - (ends[g - 1] if g else 0), assignments)
        mask = _mask_at(self.leaves, self.anchored, k, blocks, mr)
        result = [0] * self.leaves
        if self.anchored:
            result[0] = 1
            mask ^= 1
        s = self.free_sum
        rows = self._rows
        for p in range(k - self.anchored - 1, -1, -1):
            # Choosing d skips assignments to smaller first digits. Locate
            # the residual sum s-d by binary search over suffix prefix sums.
            row = rows[p]
            end = row[s]
            rest = bisect_right(row, end - 1 - cr, max(0, s - self.max_level), s) - 1
            bit = mask & -mask
            result[bit.bit_length() - 1] = s - rest
            mask ^= bit
            cr -= end - row[rest + 1]
            s = rest
        return tuple(result)

    def rank(self, levels: tuple[int, ...]) -> int:
        if (len(levels) != self.leaves
                or any(type(v) is not int or not 0 <= v <= self.max_level for v in levels)
                or (self.anchored and levels[0] != 1)
                or sum(levels) != self.free_sum + self.anchored):
            raise ValueError("invalid levels for this tree space")
        mask = sum(1 << i for i, v in enumerate(levels) if v)
        k, b, mr = _mask_rank(self.leaves, self.anchored, mask)
        if b > self.max_blocks:
            raise ValueError("frontier exceeds block limit")
        cr, s, p = 0, self.free_sum, k - self.anchored
        for v in levels[int(self.anchored):]:
            if v:
                p -= 1
                row = self._rows[p]
                cr += row[s] - row[s - v + 1]
                s -= v
        ends, groups = self._groups
        for g, (ki, bi, assignments) in enumerate(groups):
            if (ki, bi) == (k, b):
                return (ends[g - 1] if g else 0) + mr * assignments + cr
        raise AssertionError("valid level vector absent from its own space")


_EXPLICIT = TreeSpace(528)
_ANCHORED = TreeSpace(574, anchored=True)


def levels_for_digest(digest: bytes, anchored: bool) -> tuple[int, ...]:
    """Select the 64 levels for a 32-byte digest under the specified profile."""
    if type(anchored) is not bool:
        raise TypeError("anchored must be a bool")
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("expected a 32-byte digest")
    space = _ANCHORED if anchored else _EXPLICIT
    w = space.capacity
    if w < 1 << 256:
        raise ValueError("tree space cannot encode every 32-byte digest")
    return space.unrank(int.from_bytes(digest, "big") * w >> 256)
