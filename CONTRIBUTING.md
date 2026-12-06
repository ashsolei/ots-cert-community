# Contributing to OTS Cert Community

This repository is licensed under [Apache-2.0](LICENSE). See the [product contract](docs/product-contract.md) for the formats, limits and CLI exit codes that callers rely on.

## Where a change belongs

- `round4/` contains the experimental signature profiles, codecs and benchmarks. Only the flat `ADJUSTED` profile is part of the product format: a 32-byte public key and a 1,696-byte detached signature over the exact artifact bytes.
- `otscert/` contains the CLI, the local one-time signing wallet and the verifier (`core.verify`). The wallet must durably mark the key spent before computing a signature; failure afterward must not make it usable again.

## Tests and compatibility

From the repository root on Unix with Python 3.10+ and its standard library:

```sh
python3 -m unittest -v tests.test_flat tests.test_product_vectors
python3 -m unittest discover -v
sh examples/community-demo.sh
```

The first command compares [the fixed vectors](tests/flat_vectors.json) with the independent oracle in `tools/flat_vectors.py` and checks that the product accepts `ADJUSTED` but rejects other profiles, even those with the same signature length. Do not regenerate expected bytes to make a failing test pass. Document intentional format changes and retain vectors for formats that remain supported.

For a bug fix, add a test that fails before the fix and passes afterward. Test the affected boundary: for example, attempt a second signature after reopening a spent wallet. Run the full suite before submitting.

Use temporary directories for test wallets, and synthetic artifacts. Never commit real wallets (including spent wallets, backups or SQLite sidecar files) or private signing material. The deterministic vector keys are public test data; never use them to sign real artifacts.

## Check a distribution

To keep a wheel locally, run in a **fresh checkout of the intended revision** so untracked source and build outputs cannot enter the distribution:

```sh
python3 -m pip wheel --no-deps --wheel-dir dist .
sh tools/check-wheel.sh dist/ots_cert-0.1.0-py3-none-any.whl
```

Only the build uses setuptools. The wheel has no third-party runtime dependencies and installs one command, `ots-cert`. The smoke check installs it offline into a temporary environment, outside the checkout, and exercises that command.

To produce the wheel **and** the corresponding source distribution with checksums for a committed revision, use the [release bundle workflow](docs/release.sv.md). A checked bundle is not a signed attestation from a CI provider.
