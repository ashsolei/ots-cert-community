# Security policy

## Supported versions

This policy covers OTS Cert Community v0.1 (currently 0.1.0): the `ots-cert` CLI and the `otscert` and `round4` Python packages. No other release line is supported. The signature construction is experimental; support for vulnerability reports does not imply suitability for production.

## Reporting a vulnerability

Use this repository's private vulnerability reporting form (the Security tab, "Report a vulnerability") if it is enabled. Otherwise, ask a maintainer for a private channel. If you need to ask in a public issue or discussion, post only the channel request, not the vulnerability, its impact, or reproduction steps.

Once in private, include the version, what you observed, the security impact, and minimal steps to reproduce it using test data. Do not send signing wallets, private keys or confidential artifacts.

See the [product security notes](docs/product-security.sv.md) for operational limits and the [research security note](docs/sakerhet.md) for the assumptions behind the signature analysis.
