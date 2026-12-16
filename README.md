# cert-audit

`cert-audit` is a small offline Python tool that audits local X.509
certificates. It checks expiry, weak signature algorithms, short public keys,
and malformed names. Version **0.1.0**.

It is defensive and analytical: it reads local certificate files, never
contacts the network, never modifies its inputs, and has no third-party
dependencies. PEM bundles, single PEM files, and raw DER files are supported.

## What it does

- Parses X.509 certificates with a built-in DER parser (no OpenSSL or
  `cryptography` needed). Directories are scanned non-recursively for
  `.pem`, `.crt`, `.cer`, and `.der` files; hidden files are skipped.
- Reports for each certificate: subject, issuer, serial, validity dates, days
  remaining, signature algorithm, public key type and size (plus EC curve),
  SAN DNS names and IP addresses, SHA-256 fingerprint, status, and findings.
- Accepts `--now` so results are reproducible.
- Prints JSON with certificate details, flattened findings, file errors, and a
  summary by status, severity, and rule.

### Rules

| Rule | Severity | Signal |
| --- | --- | --- |
| `certificate_expired` | high | `notAfter` is before the reference time |
| `certificate_not_yet_valid` | medium | `notBefore` is after the reference time |
| `certificate_expiring_soon` | medium | not expired and `notAfter - now <= --expiry-days` (default 30) |
| `weak_signature_algorithm` | high | MD5 or SHA-1 signature algorithm (RSA, DSA, or ECDSA) |
| `unknown_signature_algorithm` | low | signature OID is not in the known table |
| `signature_algorithm_mismatch` | high | outer signature OID differs from `tbsCertificate.signature` |
| `weak_public_key` | high / medium | RSA below `--min-rsa-bits` (high below 1024), EC below `--min-ec-bits` (high below 224 bits), or DSA below 2048 bits (high below 1024) |
| `unknown_public_key_curve` | medium | EC curve OID is not recognized |
| `unsupported_public_key_algorithm` | high | public key algorithm is not RSA, EC, DSA, Ed25519, or Ed448 |
| `malformed_subject_name` | medium | subject CN is empty |
| `long_subject_name` | medium | subject CN is longer than 64 characters |
| `missing_subject_name` | medium | no CN and no SAN DNS/IP names |
| `missing_san_extension` | low | certificate has no `subjectAltName` extension |
| `malformed_dns_name` | medium | SAN DNS name is empty, too long, has an empty label, a label longer than 63 characters, a leading/trailing hyphen, invalid characters, a trailing dot, or a misplaced wildcard |

Wildcard names such as `*.example.test` are accepted when the wildcard is the
whole leftmost label.

## Install

Python 3.10 or newer is required.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
cert-audit server.pem
cert-audit /etc/ssl/certs/ca-certificates.crt
cert-audit certs/ --expiry-days 14
cert-audit old.der --now 2026-12-16T00:00:00Z
cert-audit bundle.pem --min-rsa-bits 3072 --min-ec-bits 384
python -m cert_audit server.pem
```

Exit codes: `0` when at least one certificate is parsed (even if there are
findings or some files fail), `2` when no certificate can be parsed, the file
cannot be read, or an option is invalid. The report goes to stdout as JSON;
errors go to stderr.

### Real output example

Input: `valid.pem` (RSA 2048, SHA-256, SAN `good.example`, `*.good.example`,
`192.0.2.10`, expires in 400 days) and `weak.pem` (RSA 1024, SHA-256, SAN
`legacy.example`, expires in 20 days). Both were generated with OpenSSL 3.0.
Reference time is 2026-12-16T02:00:00Z.

Command:

```bash
cert-audit valid.pem weak.pem --now 2026-12-16T02:00:00Z
```

Real output:

```json
{
  "tool": "cert-audit",
  "version": "0.1.0",
  "checked_at": "2026-12-16T02:00:00Z",
  "options": {
    "expiry_days": 30,
    "min_rsa_bits": 2048,
    "min_ec_bits": 256
  },
  "certificates": [
    {
      "path": "valid.pem",
      "index": 0,
      "subject": "CN=good.example",
      "issuer": "CN=good.example",
      "serial": "686669451934084042209535775369350584397275498107",
      "not_before": "2026-12-16T01:22:47Z",
      "not_after": "2028-01-20T01:22:47Z",
      "days_remaining": 399,
      "signature_algorithm": "sha256WithRSAEncryption",
      "public_key": {
        "type": "RSA",
        "bits": 2048,
        "curve": null
      },
      "dns_names": [
        "good.example",
        "*.good.example"
      ],
      "ip_addresses": [
        "192.0.2.10"
      ],
      "sha256": "7ecbacc3c08856d9b06e3387e89e184283cea8c16acbcca2d797a0697d99c2cc",
      "status": "valid",
      "findings": []
    },
    {
      "path": "weak.pem",
      "index": 0,
      "subject": "CN=legacy.example",
      "issuer": "CN=legacy.example",
      "serial": "368743184246822174502799952257914561361740774307",
      "not_before": "2026-12-16T01:22:47Z",
      "not_after": "2027-01-05T01:22:47Z",
      "days_remaining": 19,
      "signature_algorithm": "sha256WithRSAEncryption",
      "public_key": {
        "type": "RSA",
        "bits": 1024,
        "curve": null
      },
      "dns_names": [
        "legacy.example"
      ],
      "ip_addresses": [],
      "sha256": "b266f612a46ad8cf0a0c548c723877a3dc8e9edfc837542b414c2959b32a2f4c",
      "status": "expiring_soon",
      "findings": [
        {
          "rule": "weak_public_key",
          "severity": "medium",
          "detail": "RSA key is 1024 bits (minimum 2048)"
        },
        {
          "rule": "certificate_expiring_soon",
          "severity": "medium",
          "detail": "certificate expires in 19 days on 2027-01-05T01:22:47Z"
        }
      ]
    }
  ],
  "findings": [
    {
      "path": "weak.pem",
      "certificate_index": 0,
      "rule": "weak_public_key",
      "severity": "medium",
      "detail": "RSA key is 1024 bits (minimum 2048)"
    },
    {
      "path": "weak.pem",
      "certificate_index": 0,
      "rule": "certificate_expiring_soon",
      "severity": "medium",
      "detail": "certificate expires in 19 days on 2027-01-05T01:22:47Z"
    }
  ],
  "errors": [],
  "summary": {
    "files": 2,
    "certificates": 2,
    "errors": 0,
    "by_status": {
      "valid": 1,
      "expiring_soon": 1,
      "expired": 0,
      "not_yet_valid": 0
    },
    "findings": 2,
    "by_severity": {
      "high": 0,
      "medium": 2,
      "low": 0
    },
    "by_rule": {
      "certificate_expiring_soon": 1,
      "weak_public_key": 1
    }
  }
}
```

## Development and tests

```bash
python -m pytest
ruff check .
ruff format --check .
mypy src
```

Tests build DER certificates in-process (no network or OpenSSL required) and
cover RSA, EC, DSA, Ed25519, Ed448, PEM bundles, DER input, expiration states,
weak and mismatched signature algorithms, key-size findings and thresholds,
SAN parsing, malformed names, unreadable/invalid files, and CLI behavior. CI
runs Python 3.10, 3.11, and 3.12 with coverage gating at 85%.

## Honest limits

- This is a local field audit, not a certificate validator. It does not verify
  signatures, build or check trust chains, check CRLs/OCSP, or enforce CA/B
  Forum rules.
- Supported key algorithms are RSA, EC (named curves in the built-in table),
  DSA, Ed25519, and Ed448. Other algorithms are reported as unsupported
  rather than decoded.
- EC key size is taken from the named curve OID; an unknown curve is flagged
  but not measured. RSA size is the modulus bit length. DSA size is the size of
  `p`.
- Name checks focus on the subject CN and SAN DNS/IP entries. Internationalized
  names are not converted; characters accepted by `str.isalnum()` (including
  non-ASCII letters) pass the character check.
- SAN items other than DNS names and IP addresses (email addresses, URIs,
  directory names) are not reported or validated.
- Validity comparisons are UTC. `--now` accepts ISO-8601 timestamps only.
  Timestamps are shown with second precision.
- One invalid certificate in a bundle aborts parsing of that file; the error
  is reported and other files continue. If no certificate at all can be
  parsed, the tool exits with code `2`.
- Directory scanning is not recursive and only looks at `.pem`, `.crt`, `.cer`,
  and `.der` suffixes. Other files must be passed explicitly.
