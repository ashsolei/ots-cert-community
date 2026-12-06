"""Community command line for a local one-time wallet and detached signatures."""

import argparse
import errno
import os
import shlex
import sqlite3
import stat
import sys
from collections.abc import Sequence

from . import core, files, wallet


_ERRORS = (OSError, ValueError, RuntimeError, sqlite3.Error)
_SIDECARS = ("-journal", "-wal", "-shm")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ots-cert", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description, paths in (
        ("keygen", "create a one-time wallet and export its public key", ("wallet", "public-key")),
        ("public-key", "export the public key from a fresh or spent wallet", ("wallet", "out")),
        ("sign", "consume the wallet to sign the exact message bytes", ("wallet", "message", "signature")),
        ("verify", "verify a detached signature", ("public-key", "message", "signature")),
    ):
        command = commands.add_parser(name, help=description, allow_abbrev=False)
        for path in paths:
            command.add_argument(f"--{path}", required=True, metavar="PATH")
    return parser


def _preflight(path: str) -> None:
    """Detect ordinary destination errors without leaving a placeholder file."""
    directory, name = os.path.split(path)
    directory = directory or "."
    if not name or name in (".", ".."):
        raise ValueError(f"expected an output filename: {path!r}")
    if not stat.S_ISDIR(os.stat(directory).st_mode):
        raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), directory)
    try:
        os.lstat(path)  # A dangling symlink is an existing output, too.
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), path)
    if not os.access(directory, os.W_OK | os.X_OK):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), directory)


def _separate_from_wallet(wallet_path: str, path: str) -> None:
    # SQLite can modify the DB and these sidecars during a transaction. None
    # is a safe artifact name, even if the sidecar does not exist just now.
    database = os.path.realpath(wallet_path)
    artifact = os.path.realpath(path)
    for suffix in ("", *_SIDECARS):
        reserved = database + suffix
        if artifact != reserved:
            try:
                if not os.path.samefile(artifact, reserved):
                    continue
            except FileNotFoundError:
                continue
        raise ValueError(f"artifact path conflicts with the wallet: {path!r}")


def _run(args: argparse.Namespace) -> int:
    if args.command == "keygen":
        _preflight(args.wallet)
        _preflight(args.public_key)
        _separate_from_wallet(args.wallet, args.public_key)
        # A new database has nothing to recover. SQLite must not open or
        # remove some pre-existing file as though it belonged to this wallet.
        for suffix in _SIDECARS:
            _preflight(args.wallet + suffix)
        pk = wallet.create(args.wallet)
        try:
            files.write_new(args.public_key, pk)
        except _ERRORS as exc:
            raise RuntimeError(
                f"wallet created at {args.wallet!r}, but public key export failed: {exc}. "
                f"Recover the public key with: ots-cert public-key "
                f"--wallet={shlex.quote(args.wallet)} --out NEW_PATH"
            ) from exc
    elif args.command == "public-key":
        _preflight(args.out)
        _separate_from_wallet(args.wallet, args.out)
        files.write_new(args.out, wallet.public_key(args.wallet))
    elif args.command == "sign":
        _preflight(args.signature)
        _separate_from_wallet(args.wallet, args.signature)
        _separate_from_wallet(args.wallet, args.message)
        message = files.read_limited(args.message, core.MAX_MESSAGE)
        signature = wallet.sign(args.wallet, message)
        try:
            files.write_new(args.signature, signature)
        except _ERRORS as exc:
            raise RuntimeError(
                f"wallet is spent; signature output failed: {exc}. Do not restore a wallet backup."
            ) from exc
    else:  # verify
        message = files.read_limited(args.message, core.MAX_MESSAGE)
        # A wrong-length key or signature is invalid (1), not an I/O error
        # (2). One extra byte detects any overlength without reading it all.
        with open(args.public_key, "rb") as source:
            pk = source.read(core.PUBLIC_KEY_BYTES + 1)
        with open(args.signature, "rb") as source:
            signature = source.read(core.SIGNATURE_BYTES + 1)
        if not core.verify(pk, message, signature):
            print("invalid")
            return 1
        print("valid")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI, returning 0 for success, 1 for invalid, or 2 for error."""
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse has already printed help or usage.
        return int(exc.code)
    try:
        return _run(args)
    except _ERRORS as exc:
        print(f"ots-cert: {exc}", file=sys.stderr)
        return 2
