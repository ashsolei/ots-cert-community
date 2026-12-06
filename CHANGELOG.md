# Changelog

## 0.1.0 – unreleased

- **Community:** The Unix CLI generates a one-time SQLite wallet, exports its public key, and signs or verifies exact artifact bytes up to 1 MiB. Signing consumes the key before producing a detached signature.
- **Wire compatibility:** Only the research `round4.flat.Profile.ADJUSTED` format is supported: a raw 32-byte public key and a raw 1696-byte detached signature.
- **Distribution:** A [local release bundle](docs/release.sv.md) associates the checked source distribution and wheel with a Git commit and SHA-256 checksums. The workflow does not publish either artifact.
- **Limits:** The signature is experimental, with no production assurance or X.509 certificate handling. This entry describes unreleased source, not a published package.
