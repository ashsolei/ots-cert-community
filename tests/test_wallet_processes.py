import multiprocessing
import os
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path

from otscert import wallet
from otscert.core import verify


_TIMEOUT = 15
_REFUSED = 2
_INVALID_SIGNATURE = 3


def _sign(path, pk, message, gate):
    gate.wait()
    try:
        signature = wallet.sign(path, message)
    except ValueError:
        raise SystemExit(_REFUSED) from None

    # Only the outcome leaves this worker, never the signature.
    if not verify(pk, message, signature):
        raise SystemExit(_INVALID_SIGNATURE)


def _reap(process):
    if process.is_alive():
        process.kill()
    process.join(_TIMEOUT)
    process.close()


def _attempts(path, pk, messages):
    ctx = multiprocessing.get_context("spawn")
    gate = ctx.Barrier(len(messages), timeout=_TIMEOUT)
    with ExitStack() as cleanup:
        workers = []
        for message in messages:
            worker = ctx.Process(target=_sign, args=(path, pk, message, gate))
            worker.start()
            cleanup.callback(_reap, worker)
            workers.append(worker)

        deadline = time.monotonic() + _TIMEOUT
        for worker in workers:
            worker.join(max(0, deadline - time.monotonic()))
            if worker.exitcode is None:
                raise AssertionError("wallet signer did not finish")
        return [worker.exitcode for worker in workers]


@unittest.skipUnless(os.name == "posix", "requires a local POSIX wallet")
class WalletProcessTest(unittest.TestCase):
    def test_only_one_process_can_sign(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wallet.sqlite"
            pk = wallet.create(path)
            outcomes = _attempts(path, pk, (b"first\x00artifact", b"second\xffartifact"))
            self.assertCountEqual(outcomes, [0, _REFUSED])

            for message in (b"third", b"fourth"):
                self.assertEqual(_attempts(path, pk, (message,)), [_REFUSED])
            self.assertTrue(wallet.public_key(path) == pk)
