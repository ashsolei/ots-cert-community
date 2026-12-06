"""Bounded input and no-clobber publication for local POSIX files."""

import os
import tempfile


def read_limited(path, limit: int) -> bytes:
    """Read the exact file bytes, raising ValueError if they exceed limit."""
    if limit < 0:
        raise ValueError("negative file size limit")
    with open(path, "rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds {limit} bytes")
    return data


def write_new(path, data: bytes) -> None:
    """Publish complete bytes atomically, raising FileExistsError on collision."""
    directory, name = os.path.split(os.fsdecode(path))
    directory = os.path.realpath(directory or ".", strict=True)
    # Keep even the staging directory distinct from the requested name.
    prefix = ".tmp-" if name.startswith(".ots-") else ".ots-"
    with tempfile.TemporaryDirectory(dir=directory, prefix=prefix) as staging:
        staged = os.path.join(staging, "data")
        with open(staged, "xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        # A same-filesystem link creates the name only if it does not exist.
        os.link(staged, os.path.join(directory, name))
        # A signing key may already be spent: don't report success until the
        # directory entry for its only published signature is durable as well.
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
