"""Ascending lexicographic unranking for fixed-sum, bounded digits."""

from bisect import bisect_right
from functools import cache


@cache
def _prefixes(n: int, limit: int, total: int) -> tuple[tuple[int, ...], ...]:
    # rows[k][s+1] counts k-digit strings with sum <= s. Summing a
    # sliding window of the preceding coefficients adds one bounded digit.
    row = (0,) + (1,) * (total + 1)
    rows = [row]
    for _ in range(n):
        prefix = [0]
        for s in range(total + 1):
            count = row[s + 1] - row[max(0, s - limit)]
            prefix.append(prefix[-1] + count)
        row = tuple(prefix)
        rows.append(row)
    return tuple(rows)


def capacity(n: int, limit: int, total: int) -> int:
    row = _prefixes(n, limit, total)[n]
    return row[total + 1] - row[total]


def unrank(rank: int, n: int, limit: int, total: int) -> tuple[int, ...]:
    rows = _prefixes(n, limit, total)
    if not 0 <= rank < capacity(n, limit, total):
        raise ValueError("rank outside level-vector space")
    digits = []
    for k in range(n - 1, -1, -1):
        # Try e=0,1,... in blocks of ways(k, total-e); use the prefix
        # sums to skip whole blocks, including impossible suffixes.
        row = rows[k]
        end = row[total + 1]
        rest = bisect_right(row, end - 1 - rank, max(0, total - limit), total + 1) - 1
        digits.append(total - rest)
        rank -= end - row[rest + 1]
        total = rest
    return tuple(digits)


def levels(digest: bytes, n: int, limit: int, total: int) -> tuple[int, ...]:
    w = capacity(n, limit, total)
    if len(digest) != 32 or w < 1 << 256:
        raise ValueError("profile must encode every 32-byte digest injectively")
    rank = (int.from_bytes(digest, "big") * w) >> 256
    return unrank(rank, n, limit, total)
