"""Print flat known-answer fixtures from a standalone, deliberately slow oracle.

Does not import round4. Seeds are the chain index repeated 32 times; the
separate salt, where present, is the next such block. Never use these keys.
"""

import json
from functools import cache
from hashlib import sha256
from math import comb
from struct import pack


@cache
def ways(k, bound, s):
    if not 0 <= s <= k * bound:
        return 0
    if not k:
        return int(s == 0)
    return sum((-1)**i * comb(k, i) * comb(s-i*(bound+1)+k-1, k-1)
               for i in range(s // (bound + 1) + 1))


def oracle(name, family, n, bound, s, message):
    p = b"FLAT-SALT-OTS-v1\0" + family + pack("!3H", n, bound, s)
    chains = []
    for i in range(n):
        chain = [bytes([i]) * 32]
        for j in range(bound):
            chain.append(sha256(p + b"\x04" + pack("!IH", i, j) + chain[-1]).digest())
        chains.append(chain)
    explicit = bytes([n]) * 32 if family == b"E" else b""
    key = sha256(p + b"\1" + explicit + b"".join(c[-1] for c in chains)).digest()
    salt = chains[0][-1] if family == b"R" else explicit
    digest = sha256(p + b"\2" + key + salt + pack("!Q", len(message)) + message).digest()
    r = int.from_bytes(digest, "big") * ways(n, bound, s) // 2**256
    digits = []
    for k in reversed(range(n)):
        for e in range(bound + 1):
            w = ways(k, bound, s - e)
            if r < w:
                digits.append(e)
                s -= e
                break
            r -= w
        else:
            raise AssertionError("invalid rank")
    points = b"".join(c[bound - e] for c, e in zip(chains, digits, strict=True))
    signature = (bytes(digits[:1]) if name == "HINT" else explicit) + points
    return dict(pk=key.hex(), salt=salt.hex(), digest=digest.hex(), levels=digits,
                signature=signature.hex())


def vectors():
    msg = b"\x00Certifikat\xff\n"
    profiles = [("PLAIN", b"P", 53, 31, 722), ("EXPLICIT", b"E", 53, 31, 722),
                ("HINT", b"R", 53, 31, 722), ("SEARCH", b"R", 53, 31, 722),
                ("ADJUSTED", b"E", 52, 35, 708)]
    return dict(message=msg.hex(), profiles={
        params[0]: oracle(*params, msg) for params in profiles})


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2))
