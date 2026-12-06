"""Verify raw, detached OTS Cert signatures under a caller-supplied key."""

from round4 import flat as _flat

MAX_MESSAGE = 1 << 20
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 1696


def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """Return whether the ADJUSTED signature matches the exact artifact bytes."""
    if (type(pk) is not bytes or len(pk) != PUBLIC_KEY_BYTES
            or type(message) is not bytes or len(message) > MAX_MESSAGE
            or type(signature) is not bytes or len(signature) != SIGNATURE_BYTES):
        return False
    return _flat.verify(_flat.Profile.ADJUSTED, pk, message, signature)
