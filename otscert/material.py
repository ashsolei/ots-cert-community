"""Wallet material: raw ADJUSTED chain seeds in order, then the bound salt."""

import secrets
from hmac import compare_digest

from round4 import flat


_PROFILE = flat.Profile.ADJUSTED
_BLOCK_SIZE = 32
_BLOCK_COUNT = _PROFILE.params[0] + 1
MATERIAL_SIZE = _BLOCK_COUNT * _BLOCK_SIZE


def _regenerate(material: bytes) -> flat.SigningKey:
    if type(material) is not bytes or len(material) != MATERIAL_SIZE:
        raise ValueError("invalid signing material")

    blocks = tuple(material[i:i + _BLOCK_SIZE] for i in range(0, MATERIAL_SIZE, _BLOCK_SIZE))
    return flat._from_blocks(_PROFILE, blocks[:-1], blocks[-1])


def new() -> tuple[bytes, bytes]:
    """Generate an independent random block for every seed and for the salt."""
    material = b"".join(secrets.token_bytes(_BLOCK_SIZE) for _ in range(_BLOCK_COUNT))
    return _regenerate(material).public_key, material


def restore(material: bytes, expected_pk: bytes) -> flat.SigningKey:
    """Rebuild the live key only if its commitment matches the wallet public key."""
    if type(expected_pk) is not bytes or len(expected_pk) != 32:
        raise ValueError("invalid wallet public key")
    key = _regenerate(material)
    if not compare_digest(key.public_key, expected_pk):
        raise ValueError("signing material does not match wallet public key")
    return key
