# OTS Cert Community 0.1: integration contract

OTS Cert Community is an Apache-2.0 Python package with one command, `ots-cert`. It accepts exact artifact bytes (including empty or binary files); it does not parse X.509, issue a CA chain, or claim production assurance for the experimental signature. There is no hosted service, subscription check, telemetry or network signing API.

## Command line

Python 3.10+, Unix, standard library. `ots-cert`, or `python3 -m otscert`, has:

```
keygen --wallet PATH --public-key PATH
public-key --wallet PATH --out PATH
sign --wallet PATH --message PATH --signature PATH
verify --public-key PATH --message PATH --signature PATH
```

Binary interoperable format: `round4.flat.Profile.ADJUSTED` only, raw 32-byte public key, raw 1696-byte detached signature, no embedded trust. Exit 0 success/valid, 1 invalid signature, 2 operational/usage error. Product message size limit 1 MiB. Output files must not overwrite existing files. Wallet contains one key, in SQLite; generation refuses existing paths. Consumption must commit durably **before** computing or releasing a signature. A spent wallet can still export its public key. An interrupted or failed write after consumption can burn the key; never restore, copy, fork or retry from a backup of an active signer. Manually distribute the public key before selecting the signed artifact.

## Python API

Shared Python contracts: `otscert.wallet.create(path) -> bytes`, `public_key(path) -> bytes`, `sign(path, message: bytes) -> bytes`; `otscert.files.read_limited(path, limit) -> bytes`, `write_new(path, data)`, `otscert.core.verify(pk, message, signature) -> bool`, `otscert.core.MAX_MESSAGE = 1048576`. `otscert.material.new() -> (pk:bytes, material:bytes)`; `otscert.material.restore(material:bytes, expected_pk:bytes)` returns a live signing key only for matching material.

The verifier takes the trusted public key from its caller, never from the signature or the message.
