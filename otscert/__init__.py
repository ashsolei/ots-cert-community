"""OTS Cert: verification of signatures on raw artifact bytes."""

from .core import MAX_MESSAGE, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, verify

__version__ = "0.1.0"
__all__ = ["verify", "MAX_MESSAGE", "PUBLIC_KEY_BYTES", "SIGNATURE_BYTES", "__version__"]
