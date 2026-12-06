"""A single-use SQLite wallet on an operator-controlled local POSIX filesystem."""

import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from pathlib import Path

from . import material
from .core import MAX_MESSAGE, PUBLIC_KEY_BYTES


_VERSION = 1
_APPLICATION_ID = 0x4F545357  # OTSW; a registry (OTSE) is not a wallet.
_SCHEMA = """
    CREATE TABLE wallet (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        public_key BLOB NOT NULL CHECK (typeof(public_key) = 'blob' AND length(public_key) = 32),
        material BLOB CHECK (material IS NULL OR typeof(material) = 'blob')
    )
"""


def _private_file(path: Path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise PermissionError("wallet must be a regular file owned by this user, "
                              "with mode 0600 and no other hard links")
    return info


@contextmanager
def _transaction(path, *, write, created=None):
    path = Path(path).absolute()
    info = _private_file(path)
    if created is not None and not os.path.samestat(created, info):
        raise ValueError("wallet changed during creation")
    # mode=rw is intentional even for export: SQLite can recover a hot journal,
    # but must never implicitly create a missing wallet. as_uri escapes filenames.
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                 isolation_level=None)) as db:
        if not os.path.samestat(info, _private_file(path)):
            raise ValueError("wallet changed while opening")
        # EXTRA includes FULL and additionally syncs the directory after SQLite
        # unlinks the rollback journal. The burn must survive a power failure.
        db.execute("PRAGMA fullfsync = ON")
        db.execute("PRAGMA synchronous = EXTRA")
        db.execute("PRAGMA secure_delete = ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
            raise ValueError("unsupported wallet journal mode")
        if created is None and (
            db.execute("PRAGMA application_id").fetchone() != (_APPLICATION_ID,)
            or db.execute("PRAGMA user_version").fetchone() != (_VERSION,)
        ):
            raise ValueError("unsupported wallet version")
        yield db
        db.commit()  # Closing without a successful commit rolls back; never retry a burn.


def create(path) -> bytes:
    """Create a new private wallet; never open an existing path for initialization."""
    path = Path(path).absolute()
    # SQLite would treat an unrelated file at a journal name as its own.
    for suffix in ("-journal", "-wal", "-shm"):
        if os.path.lexists(str(path) + suffix):
            raise FileExistsError("wallet journal or shared-memory path already exists")
    pk, secret = material.new()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    created = os.fstat(fd)
    try:
        try:
            os.fchmod(fd, 0o600)
        finally:
            # Closing a separate fd during another SQLite connection's transaction
            # can release POSIX locks. Close ours before initializing the database.
            os.close(fd)
        with _transaction(path, write=True, created=created) as db:
            db.execute(_SCHEMA)
            db.execute("INSERT INTO wallet VALUES (1, ?, ?)", (pk, secret))
            db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
            db.execute(f"PRAGMA user_version = {_VERSION}")
    except Exception:
        # Don't leave a half-initialized database blocking a normal retry.
        if path.exists() and os.path.samestat(created, path.lstat()):
            path.unlink()
        raise
    return pk


def public_key(path) -> bytes:
    """Export the commitment without loading any private material."""
    with _transaction(path, write=False) as db:
        row = db.execute("SELECT public_key FROM wallet WHERE id = 1").fetchone()
        if row is None or type(row[0]) is not bytes or len(row[0]) != PUBLIC_KEY_BYTES:
            raise ValueError("invalid wallet public key")
        return row[0]


def sign(path, message: bytes) -> bytes:
    """Consume first. An interruption after commit can burn, but never rearm, the key."""
    if type(message) is not bytes:
        raise TypeError("message must be immutable bytes")
    if len(message) > MAX_MESSAGE:
        raise ValueError("message exceeds wallet size limit")

    # BEGIN IMMEDIATE serializes contenders before any of them reads a secret.
    with _transaction(path, write=True) as db:
        row = db.execute(
            "SELECT public_key, material FROM wallet WHERE id = 1 AND material IS NOT NULL"
        ).fetchone()
        if row is None:
            raise ValueError("wallet has no unspent key")
        pk, secret = row
        if db.execute("UPDATE wallet SET material = NULL WHERE id = 1").rowcount != 1:
            raise ValueError("wallet key not consumed")

    # No live signing key exists unless COMMIT and close both succeeded.
    return material.restore(secret, pk).sign(message)
