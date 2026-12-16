# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Stdlib-only DER parser for X.509 certificates (PEM bundles, single PEM, DER).
- Extract subject, issuer, serial, validity, signature algorithm, public key type/size/curve, SAN DNS/IP names, and SHA-256 fingerprint.
- Audit rules for expiry states, weak or unknown signature algorithms, signature mismatches, weak keys and unknown curves, and malformed or missing names.
- Configurable `--expiry-days`, `--min-rsa-bits`, `--min-ec-bits`, and `--now`.
- JSON report with per-certificate details, flattened findings, errors, and summaries.
- CLI entry point `cert-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/cert-audit/releases/tag/v0.1.0
