"""Flat research profiles. The verifier takes a trusted profile AND public key."""

import secrets
from dataclasses import dataclass
from enum import Enum
from functools import cache
from hashlib import sha256
from hmac import compare_digest
from struct import pack
from threading import Lock

from .levels import levels


class Profile(Enum):
    PLAIN = (b"P", 53, 31, 722, False)
    EXPLICIT = (b"E", 53, 31, 722, False)
    HINT = (b"R", 53, 31, 722, True)
    SEARCH = (b"R", 53, 31, 722, False)
    ADJUSTED = (b"E", 52, 35, 708, False)

    @property
    def params(self):
        return self.value[1:4]

    @property
    def family(self):
        return self.value[0]

    @property
    def prefix(self):
        return b"FLAT-SALT-OTS-v1\0" + self.family + pack(">HHH", *self.params)

    @property
    def signature_size(self):
        return 32 * (self.params[0] + (self.family == b"E")) + self.value[4]


@cache
def _tags(prefix, n, limit):
    # j names the edge from T_j to T_(j+1), not its destination.
    return tuple(tuple(prefix + b"\x04" + pack(">IH", i, j) for j in range(limit))
                 for i in range(n))


def _walk(tags, point, start, stop):
    for tag in tags[start:stop]:
        point = sha256(tag + point).digest()
    return point


def _digest(prefix, pk, salt, message):
    h = sha256(prefix + b"\x02" + pk + salt + pack(">Q", len(message)))
    h.update(message)
    return h.digest()


def _commit(prefix, bound_salt, endpoints):
    return sha256(prefix + b"\x01" + bound_salt + b"".join(endpoints)).digest()


class SigningKey:
    """Single use in one live process. No serialization or crash-safe storage."""

    def __init__(self, profile, public_key, seeds, salt):
        self._profile = profile
        self._public_key = public_key
        self._state = (seeds, salt)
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
            seeds, salt = self._state
            self._state = None  # Fail closed even if hashing is interrupted.
        p = self._profile
        n, limit, total = p.params
        tags = _tags(p.prefix, n, limit)
        digits = levels(_digest(p.prefix, self.public_key, salt, message), n, limit, total)
        points = b"".join(_walk(chain, seed, 0, limit - e)
                          for chain, seed, e in zip(tags, seeds, digits, strict=True))
        if p is Profile.HINT:
            return bytes([digits[0]]) + points
        return salt + points if p.family == b"E" else points


def generate(profile: Profile) -> SigningKey:
    return _generate(profile, secrets.token_bytes)


def _generate(profile, random_bytes):
    """Private fixture hook; generate() always uses system randomness."""
    n = profile.params[0]
    seeds = tuple(random_bytes(32) for _ in range(n))
    bound_salt = random_bytes(32) if profile.family == b"E" else b""
    return _from_blocks(profile, seeds, bound_salt)


def _from_blocks(profile, seeds, bound_salt):
    """Reconstruct a key from the ordered secret blocks of its profile."""
    n, limit, _ = profile.params
    if (len(seeds) != n or any(type(seed) is not bytes or len(seed) != 32 for seed in seeds)
            or type(bound_salt) is not bytes or len(bound_salt) != (32 if profile.family == b"E" else 0)):
        raise ValueError("invalid signing key blocks")
    endpoints = tuple(_walk(tags, seed, 0, limit)
                      for tags, seed in zip(_tags(profile.prefix, n, limit), seeds, strict=True))
    pk = _commit(profile.prefix, bound_salt, endpoints)
    salt = endpoints[0] if profile.family == b"R" else bound_salt
    return SigningKey(profile, pk, seeds, salt)


@dataclass
class VerifyWork:
    """Optional cumulative counters; not needed by the timed verifier."""

    hypotheses: int = 0
    key_checks: int = 0


def verify(profile: Profile, public_key: bytes, message: bytes, signature: bytes,
           *, work: VerifyWork | None = None) -> bool:
    if (type(public_key) is not bytes or len(public_key) != 32
            or type(message) is not bytes or type(signature) is not bytes
            or len(signature) != profile.signature_size):
        return False
    n, limit, total = profile.params
    prefix = profile.prefix
    tags = _tags(prefix, n, limit)
    bound_salt = signature[:32] if profile.family == b"E" else b""
    offset = len(bound_salt) + (profile is Profile.HINT)
    points = tuple(signature[i:i+32] for i in range(offset, len(signature), 32))

    def matches(salt, depth=None):
        digits = levels(_digest(prefix, public_key, salt, message), n, limit, total)
        if depth is not None and digits[0] != depth:
            return False
        if work is not None:
            work.key_checks += 1
        # If we already recovered U, it *is* endpoint zero. Never walk twice.
        endpoints = [] if depth is None else [salt]
        for i in range(len(endpoints), n):
            endpoints.append(_walk(tags[i], points[i], limit - digits[i], limit))
        return compare_digest(_commit(prefix, bound_salt, endpoints), public_key)

    if profile.family != b"R":
        return matches(bound_salt)
    depths = (signature[0],) if profile is Profile.HINT else range(limit + 1)
    for depth in depths:
        if depth > limit:
            return False
        if work is not None:
            work.hypotheses += 1
        # The step tags include j. Each candidate starts at a *different*
        # hypothesized position; do not extend the preceding candidate.
        candidate = _walk(tags[0], points[0], limit - depth, limit)
        if matches(candidate, depth):
            return True
    return False
