"""Reconstructed comparison profiles, not a historical wire format.

All hashes are SHA-256. Let P = b"TREE-SALT-OTS-v1\\0" followed by ASCII
E (explicit) or A (anchored). The tag, chain index i, step j, height h and
first leaf index i of a subtree are each one byte. Concatenations:

  T[i,j+1] = H(P || 04 || i || j || T[i,j])       (independent random T[i,0])
  node     = H(P || 03 || h || i || left || right) (leaves are T[i,31])
  pk       = H(P || 01 || bound_salt || root)      (root has h=6, i=0)
  digest   = H(P || 02 || pk || salt || u64be(len(message)) || message)

The explicit profile uses an independent 32-byte salt as both salts; the
anchored profile uses empty bound_salt and T[0,30] as salt. The sibling
tree_codec module defines the digest-to-levels reconstruction. The free levels
sum to 528 (explicit) or 574 (anchored). In the latter case e[0]=1 makes
the total 575; a total of 574 would not fit every 256-bit digest at this cap.

The wire contains only 32-byte blocks. Explicit signatures start with salt.
Both profiles then traverse the tree in preorder, left before right: emit
one node for a wholly zero-level subtree, or T[i,31-e[i]] at a nonzero leaf.
There are no shape flags or padding. In anchored signatures the first proof
block *is* the salt and is not repeated. The profile is trusted externally.
"""

import secrets
from functools import cache
from hashlib import sha256
from hmac import compare_digest
from threading import Lock

from .tree_codec import levels_for_digest


_BLOCK = 32
_HEIGHT = 6
_N = 1 << _HEIGHT
_LAST = 31


def _prefix(anchored):
    return b"TREE-SALT-OTS-v1\0" + (b"A" if anchored else b"E")


@cache
def _chain_tags(prefix):
    return tuple(tuple(prefix + bytes((4, i, j)) for j in range(_LAST))
                 for i in range(_N))


def _walk(tags, point, start, stop):
    for tag in tags[start:stop]:
        point = sha256(tag + point).digest()
    return point


def _node(prefix, height, first, left, right):
    return sha256(prefix + bytes((3, height, first)) + left + right).digest()


def _commit(prefix, bound_salt, root):
    return sha256(prefix + b"\x01" + bound_salt + root).digest()


def _digest(prefix, pk, salt, message):
    digest = sha256(prefix + b"\x02" + pk + salt + len(message).to_bytes(8, "big"))
    digest.update(message)
    return digest.digest()


def _frontier(levels, first=0, height=_HEIGHT):
    """Yield the unique maximal hidden subtrees and the revealed leaves."""
    if height == 0 or not any(levels[first:first + (1 << height)]):
        yield first, height
        return
    half = 1 << (height - 1)
    yield from _frontier(levels, first, height - 1)
    yield from _frontier(levels, first + half, height - 1)


class SigningKey:
    """Single-use in one live process; no serialization or crash-safe storage."""

    __slots__ = ("_anchored", "_public_key", "_state", "_lock")

    def __init__(self, anchored, pk, seeds, salt, tree):
        self._anchored = anchored
        self._public_key = pk
        self._state = (seeds, salt, tree)
        self._lock = Lock()

    @property
    def public_key(self) -> bytes:
        return self._public_key

    def __reduce_ex__(self, protocol):
        raise TypeError("one-time keys must not be copied or serialized")

    def sign(self, message: bytes) -> bytes:
        if type(message) is not bytes:
            raise TypeError("sign the final immutable message bytes")
        with self._lock:
            if self._state is None:
                raise ValueError("one-time key already used")
            seeds, salt, tree = self._state
            self._state = None  # Consume before doing any message-dependent work.

        prefix = _prefix(self._anchored)
        tags = _chain_tags(prefix)
        levels = levels_for_digest(_digest(prefix, self.public_key, salt, message), self._anchored)
        blocks = [] if self._anchored else [salt]
        for i, height in _frontier(levels):
            if self._anchored and i == 0:
                blocks.append(salt)  # e[0] = 1: the needed T[0,30] is already known.
            elif height == 0 and levels[i]:
                blocks.append(_walk(tags[i], seeds[i], 0, _LAST - levels[i]))
            else:
                blocks.append(tree[height][i >> height])
        return b"".join(blocks)


def generate(anchored: bool) -> SigningKey:
    """Generate a fresh system-random one-time key for the selected profile."""
    return _generate(anchored, secrets.token_bytes)


def _generate(anchored, random_bytes):
    """Private fixture hook. Production callers use generate()."""
    if type(anchored) is not bool:
        raise TypeError("anchored must be a bool")
    prefix = _prefix(anchored)
    tags = _chain_tags(prefix)
    seeds = tuple(random_bytes(_BLOCK) for _ in range(_N))
    bound_salt = b"" if anchored else random_bytes(_BLOCK)
    if anchored:
        salt = _walk(tags[0], seeds[0], 0, _LAST - 1)
        first = _walk(tags[0], salt, _LAST - 1, _LAST)
    else:
        salt = bound_salt
        first = _walk(tags[0], seeds[0], 0, _LAST)
    tree = [(first,) + tuple(_walk(tags[i], seeds[i], 0, _LAST) for i in range(1, _N))]
    for height in range(1, _HEIGHT + 1):
        children = tree[-1]
        tree.append(tuple(_node(prefix, height, i << (height - 1), children[i], children[i + 1])
                          for i in range(0, len(children), 2)))
    pk = _commit(prefix, bound_salt, tree[-1][0])
    return SigningKey(anchored, pk, seeds, salt, tree)


def verify(anchored: bool, public_key: bytes, message: bytes, signature: bytes) -> bool:
    if (type(anchored) is not bool or type(public_key) is not bytes or len(public_key) != _BLOCK
            or type(message) is not bytes or type(signature) is not bytes
            or not _BLOCK <= len(signature) <= (1792 if anchored else 1824)
            or len(signature) % _BLOCK != 0):
        return False
    prefix = _prefix(anchored)
    tags = _chain_tags(prefix)
    salt = signature[:_BLOCK]
    bound_salt = b"" if anchored else salt
    levels = levels_for_digest(_digest(prefix, public_key, salt, message), anchored)
    spans = tuple(_frontier(levels))
    if len(signature) != len(bound_salt) + _BLOCK * len(spans):
        return False

    # Preorder visits the frontier left-to-right. A right child completes its
    # parent: its same-height left sibling is on top of the stack. This folds
    # only the visible skeleton, never expanding an opaque subtree.
    stack = []
    for k, (i, height) in enumerate(spans):
        offset = len(bound_salt) + k * _BLOCK
        point = signature[offset:offset + _BLOCK]
        if height == 0 and levels[i]:
            point = _walk(tags[i], point, _LAST - levels[i], _LAST)
        while i & (1 << height):
            i -= 1 << height
            height += 1
            point = _node(prefix, height, i, stack.pop(), point)
        stack.append(point)
    return compare_digest(_commit(prefix, bound_salt, stack[0]), public_key)
