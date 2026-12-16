"""Tests for cert_audit.audit."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from cert_builder import (
    MD5_RSA,
    P192_OID,
    P224_OID,
    P256_OID,
    P384_OID,
    P521_OID,
    SHA1_RSA,
    SHA256_RSA,
    build_cert,
    dsa_spki,
    ec_spki,
    ed25519_spki,
    rsa_spki,
    to_pem,
    unknown_spki,
)

from cert_audit.audit import (
    AuditOptions,
    InputError,
    analyze_files,
    audit_certificate,
    dns_name_problem,
    parse_now,
)
from cert_audit.x509 import parse_der

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)


def make_options(**overrides: object) -> AuditOptions:
    values: dict[str, object] = {"now": NOW}
    values.update(overrides)
    return AuditOptions(**values)  # type: ignore[arg-type]


def audit(**cert_kwargs: object) -> tuple[list[dict[str, str]], str]:
    return audit_certificate(parse_der(build_cert(**cert_kwargs)), make_options())


def rules(findings: list[dict[str, str]]) -> list[str]:
    return [finding["rule"] for finding in findings]


def test_clean_certificate_has_no_findings() -> None:
    findings, status = audit()
    assert findings == []
    assert status == "valid"


def test_expiry_states() -> None:
    findings, status = audit(
        not_before=datetime(2025, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )
    assert status == "expired"
    assert rules(findings) == ["certificate_expired"]
    assert findings[0]["severity"] == "high"
    assert "2026-12-01T00:00:00Z" in findings[0]["detail"]

    findings, status = audit(
        not_before=datetime(2027, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2028, 1, 1, tzinfo=timezone.utc),
    )
    assert status == "not_yet_valid"
    assert rules(findings) == ["certificate_not_yet_valid"]
    assert findings[0]["severity"] == "medium"

    findings, status = audit(not_after=datetime(2027, 1, 1, tzinfo=timezone.utc))
    assert status == "expiring_soon"
    assert rules(findings) == ["certificate_expiring_soon"]
    assert findings[0]["severity"] == "medium"
    assert findings[0]["detail"] == "certificate expires in 16 days on 2027-01-01T00:00:00Z"

    findings, status = audit_certificate(
        parse_der(build_cert(not_after=datetime(2027, 1, 1, tzinfo=timezone.utc))),
        make_options(expiring_days=10),
    )
    assert status == "valid"
    assert findings == []
    findings, status = audit_certificate(
        parse_der(build_cert(not_after=datetime(2027, 1, 1, tzinfo=timezone.utc))),
        make_options(expiring_days=16),
    )
    assert status == "expiring_soon"
    assert rules(findings) == ["certificate_expiring_soon"]


@pytest.mark.parametrize(
    ("signature_oid", "name"),
    [
        (MD5_RSA, "md5WithRSAEncryption"),
        (SHA1_RSA, "sha1WithRSAEncryption"),
        ("1.2.840.10040.4.3", "dsaWithSHA1"),
        ("1.2.840.10045.4.1", "ecdsa-with-SHA1"),
    ],
)
def test_weak_signature_algorithms(signature_oid: str, name: str) -> None:
    findings, status = audit(signature_oid=signature_oid)
    assert status == "valid"
    assert rules(findings) == ["weak_signature_algorithm"]
    assert findings[0]["severity"] == "high"
    assert name in findings[0]["detail"]


def test_unknown_signature_algorithm() -> None:
    findings, _ = audit(signature_oid="1.2.3.4.5")
    assert rules(findings) == ["unknown_signature_algorithm"]
    assert findings[0]["severity"] == "low"
    assert "1.2.3.4.5" in findings[0]["detail"]


def test_signature_algorithm_mismatch() -> None:
    findings, _ = audit(signature_oid=SHA256_RSA, tbs_signature_oid=SHA1_RSA)
    assert rules(findings) == ["signature_algorithm_mismatch"]
    assert findings[0]["severity"] == "high"
    assert SHA256_RSA in findings[0]["detail"]
    assert SHA1_RSA in findings[0]["detail"]


@pytest.mark.parametrize(
    ("spki", "rule", "severity"),
    [
        (rsa_spki(1023), "weak_public_key", "high"),
        (rsa_spki(1024), "weak_public_key", "medium"),
        (rsa_spki(1536), "weak_public_key", "medium"),
        (ec_spki(P192_OID), "weak_public_key", "high"),
        (ec_spki(P224_OID), "weak_public_key", "medium"),
        (dsa_spki(512), "weak_public_key", "high"),
        (dsa_spki(1024), "weak_public_key", "medium"),
        (ec_spki("1.2.3.4"), "unknown_public_key_curve", "medium"),
        (unknown_spki(), "unsupported_public_key_algorithm", "high"),
    ],
)
def test_weak_or_unknown_keys(spki: bytes, rule: str, severity: str) -> None:
    findings, _ = audit(spki=spki)
    assert rules(findings) == [rule]
    assert findings[0]["severity"] == severity


@pytest.mark.parametrize(
    "spki",
    [
        rsa_spki(2048),
        rsa_spki(3072),
        ec_spki(P256_OID),
        ec_spki(P384_OID),
        ec_spki(P521_OID),
        ed25519_spki(),
        dsa_spki(None),
    ],
)
def test_acceptable_keys(spki: bytes) -> None:
    findings, _ = audit(spki=spki)
    assert findings == []


def test_key_thresholds_are_configurable() -> None:
    cert = parse_der(build_cert(spki=rsa_spki(2048)))
    findings, _ = audit_certificate(cert, make_options(min_rsa_bits=4096))
    assert rules(findings) == ["weak_public_key"]
    assert findings[0]["severity"] == "medium"
    cert = parse_der(build_cert(spki=rsa_spki(1024)))
    findings, _ = audit_certificate(cert, make_options(min_rsa_bits=1024))
    assert findings == []
    cert = parse_der(build_cert(spki=ec_spki(P256_OID)))
    findings, _ = audit_certificate(cert, make_options(min_ec_bits=384))
    assert rules(findings) == ["weak_public_key"]
    assert findings[0]["severity"] == "medium"
    cert = parse_der(build_cert(spki=ec_spki(P224_OID)))
    findings, _ = audit_certificate(cert, make_options(min_ec_bits=200))
    assert findings == []


def test_dns_name_problem() -> None:
    for valid in (
        "example.test",
        "*.example.test",
        "sub-1.example.test",
        "xn--bcher-kva.example",
        "a" * 63 + ".test",
    ):
        assert dns_name_problem(valid) is None
    problem = {
        "": "is empty",
        "example.test.": "ends with a dot",
        "a..test": "contains an empty label",
        "-bad.test": "has a label that starts or ends with a hyphen",
        "bad-.test": "has a label that starts or ends with a hyphen",
        "bad_name.test": "contains invalid characters",
        "a" * 64 + ".test": "has a label longer than 63 characters",
        "a." * 127 + "test": "is longer than 253 characters",
        "a.*.test": "contains a misplaced wildcard",
        "*a.test": "contains a misplaced wildcard",
        "*": "contains a misplaced wildcard",
    }
    for name, expected in problem.items():
        assert dns_name_problem(name) == expected, name


def test_malformed_names_and_san_findings() -> None:
    findings, _ = audit(san_dns=["bad_name.test", "ok.test", "*.ok.test"])
    assert rules(findings) == ["malformed_dns_name"]
    assert "bad_name.test" in findings[0]["detail"]
    assert findings[0]["severity"] == "medium"

    findings, _ = audit(subject={"CN": "a" * 65})
    assert rules(findings) == ["long_subject_name"]
    findings, _ = audit(subject={"CN": "a" * 64})
    assert findings == []
    findings, _ = audit(subject={"CN": ""})
    assert rules(findings) == ["malformed_subject_name"]
    findings, _ = audit(subject={"O": "No CN Org"}, include_san=False)
    assert rules(findings) == ["missing_subject_name", "missing_san_extension"]
    findings, _ = audit(subject={"O": "No CN Org"})
    assert findings == []
    findings, _ = audit(include_san=False)
    assert rules(findings) == ["missing_san_extension"]
    assert findings[0]["severity"] == "low"
    findings, _ = audit(include_extensions=False)
    assert rules(findings) == ["missing_san_extension"]


def test_parse_now() -> None:
    assert parse_now("2026-12-16T00:00:00Z") == NOW
    assert parse_now("2026-12-16 01:00:00.5+01:00") == datetime(
        2026, 12, 16, 0, 0, 0, 500000, tzinfo=timezone.utc
    )
    assert parse_now("2026-12-15T19:00:00-0500") == NOW
    for bad in (
        "garbage",
        "2026-13-01T00:00:00Z",
        "2026-12-16T00:00:00+2500",
        "2026-12-16T00:00:00+02:60",
    ):
        with pytest.raises(InputError, match="invalid --now timestamp"):
            parse_now(bad)


def test_analyze_files_directory(tmp_path: Path) -> None:
    (tmp_path / "valid.pem").write_text(to_pem(build_cert()), encoding="ascii")
    (tmp_path / "expiring.pem").write_text(
        to_pem(build_cert(serial=2, not_after=datetime(2027, 1, 1, tzinfo=timezone.utc))),
        encoding="ascii",
    )
    bundle = to_pem(
        build_cert(
            serial=3,
            not_before=datetime(2024, 1, 1, tzinfo=timezone.utc),
            not_after=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
    ) + to_pem(build_cert(serial=4, subject={"CN": "second.example"}, san_dns=["second.example"]))
    (tmp_path / "bundle.pem").write_text(bundle, encoding="ascii")
    (tmp_path / "broken.crt").write_bytes(b"\x02\x01\x05")
    (tmp_path / "notes.txt").write_text("ignored", encoding="ascii")
    (tmp_path / ".hidden.pem").write_text(to_pem(build_cert()), encoding="ascii")

    report = analyze_files([tmp_path], make_options())
    assert report["tool"] == "cert-audit"
    assert report["version"] == "0.1.0"
    assert report["checked_at"] == "2026-12-16T00:00:00Z"
    assert report["options"] == {"expiry_days": 30, "min_rsa_bits": 2048, "min_ec_bits": 256}
    assert report["summary"]["files"] == 4
    assert report["summary"]["certificates"] == 4
    assert report["summary"]["errors"] == 1
    assert report["errors"] == [
        {"path": str(tmp_path / "broken.crt"), "error": "not a single DER certificate"}
    ]
    assert report["summary"]["by_status"] == {
        "valid": 2,
        "expiring_soon": 1,
        "expired": 1,
        "not_yet_valid": 0,
    }
    assert report["summary"]["findings"] == 2
    assert report["summary"]["by_severity"] == {"high": 1, "medium": 1, "low": 0}
    assert report["summary"]["by_rule"] == {
        "certificate_expired": 1,
        "certificate_expiring_soon": 1,
    }
    certificates = {entry["serial"]: entry for entry in report["certificates"]}
    assert certificates["4097"]["status"] == "valid"
    assert certificates["4097"]["days_remaining"] == 167
    assert certificates["4097"]["subject"] == "CN=example.test"
    assert certificates["4097"]["issuer"] == "CN=Test CA"
    assert certificates["4097"]["public_key"] == {"type": "RSA", "bits": 2048, "curve": None}
    assert certificates["4097"]["dns_names"] == ["example.test"]
    assert certificates["4097"]["ip_addresses"] == []
    assert len(certificates["4097"]["sha256"]) == 64
    assert certificates["4097"]["findings"] == []
    assert certificates["2"]["status"] == "expiring_soon"
    assert certificates["3"]["status"] == "expired"
    assert certificates["3"]["days_remaining"] < 0
    assert certificates["4"]["subject"] == "CN=second.example"
    expired_finding = next(
        finding for finding in report["findings"] if finding["rule"] == "certificate_expired"
    )
    assert expired_finding["path"] == str(tmp_path / "bundle.pem")
    assert expired_finding["certificate_index"] == 0
    assert expired_finding["severity"] == "high"


def test_analyze_files_errors(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="no certificate paths"):
        analyze_files([], make_options())
    with pytest.raises(InputError, match="expiry-days"):
        analyze_files([tmp_path], make_options(expiring_days=-1))
    with pytest.raises(InputError, match="minimum key sizes"):
        analyze_files([tmp_path], make_options(min_rsa_bits=0))
    with pytest.raises(InputError, match="minimum key sizes"):
        analyze_files([tmp_path], make_options(min_ec_bits=0))
    with pytest.raises(InputError, match="no certificate files found"):
        analyze_files([tmp_path], make_options())
    (tmp_path / "notes.txt").write_text("text", encoding="ascii")
    with pytest.raises(InputError, match="no certificate files found"):
        analyze_files([tmp_path], make_options())
    with pytest.raises(InputError, match="cannot read"):
        analyze_files([tmp_path / "missing.pem"], make_options())
    bad = tmp_path / "bad.pem"
    bad.write_text("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
    with pytest.raises(InputError, match="invalid PEM base64"):
        analyze_files([bad], make_options())
