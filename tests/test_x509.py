"""Tests for cert_audit.x509."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import pytest
from cert_builder import (
    EC_OID,
    P256_OID,
    P384_OID,
    SHA256_RSA,
    build_cert,
    der_int,
    der_oid,
    der_seq,
    der_tlv,
    dsa_spki,
    ec_spki,
    ed448_spki,
    ed25519_spki,
    rsa_spki,
    to_pem,
    unknown_spki,
)

from cert_audit import x509
from cert_audit.x509 import (
    CertificateError,
    PublicKey,
    format_name,
    load_certificates,
    parse_der,
    parse_public_key,
)


def test_parse_valid_certificate() -> None:
    der = build_cert()
    cert = parse_der(der)
    assert format_name(cert.subject) == "CN=example.test"
    assert format_name(cert.issuer) == "CN=Test CA"
    assert cert.serial == 4097
    assert cert.not_before == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert cert.not_after == datetime(2027, 6, 1, tzinfo=timezone.utc)
    assert cert.signature_oid == SHA256_RSA
    assert cert.signature_algorithm == "sha256WithRSAEncryption"
    assert cert.signature_status == "strong"
    assert cert.tbs_signature_oid == SHA256_RSA
    assert cert.public_key == PublicKey("RSA", 2048, None)
    assert cert.dns_names == ("example.test",)
    assert cert.ip_addresses == ()
    assert cert.has_san is True
    assert cert.fingerprint_sha256 == hashlib.sha256(der).hexdigest()


def test_generalized_time_and_san_ips() -> None:
    der = build_cert(
        generalized_time=True,
        san_dns=["*.example.test", "alt.example.test"],
        san_ips=["192.0.2.10", "2001:db8::1"],
    )
    cert = parse_der(der)
    assert cert.not_before == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert cert.not_after == datetime(2027, 6, 1, tzinfo=timezone.utc)
    assert cert.dns_names == ("*.example.test", "alt.example.test")
    assert cert.ip_addresses == ("192.0.2.10", "2001:db8::1")
    assert cert.has_san is True


def test_subject_with_extra_attributes() -> None:
    der = build_cert(
        subject={"C": "ES", "O": "Example Org", "OU": "Security", "CN": "example.test"},
        issuer={"CN": "Root CA", "O": "Example Org", "1.2.840.113549.1.9.1": "ca@example.test"},
    )
    cert = parse_der(der)
    assert format_name(cert.subject) == "C=ES, O=Example Org, OU=Security, CN=example.test"
    assert format_name(cert.issuer) == "CN=Root CA, O=Example Org, emailAddress=ca@example.test"


def test_no_san_extension() -> None:
    cert = parse_der(build_cert(include_san=False))
    assert cert.has_san is False
    assert cert.dns_names == ()
    cert = parse_der(build_cert(include_extensions=False))
    assert cert.has_san is False


@pytest.mark.parametrize(
    ("spki", "expected"),
    [
        (rsa_spki(2048), PublicKey("RSA", 2048, None)),
        (rsa_spki(1024), PublicKey("RSA", 1024, None)),
        (ec_spki(P256_OID), PublicKey("EC", 256, "prime256v1")),
        (ec_spki(P384_OID), PublicKey("EC", 384, "secp384r1")),
        (ec_spki("1.2.3.4"), PublicKey("EC", None, "1.2.3.4")),
        (ec_spki(with_params=False), PublicKey("EC", None, "unknown")),
        (ed25519_spki(), PublicKey("Ed25519", 256, None)),
        (ed448_spki(), PublicKey("Ed448", 456, None)),
        (dsa_spki(1024), PublicKey("DSA", 1024, None)),
        (dsa_spki(None), PublicKey("DSA", None, None)),
        (unknown_spki("1.2.3.4.5"), PublicKey("1.2.3.4.5", None, None)),
    ],
)
def test_public_key_types(spki: bytes, expected: PublicKey) -> None:
    cert = parse_der(build_cert(spki=spki))
    assert cert.public_key == expected


def test_public_key_errors() -> None:
    with pytest.raises(CertificateError, match="SubjectPublicKeyInfo"):
        parse_public_key(der_seq(der_int(1)))
    with pytest.raises(CertificateError, match="public key algorithm"):
        parse_public_key(der_seq(der_int(1)) + der_tlv(0x03, b"\x00\x01"))
    with pytest.raises(CertificateError, match="empty public key"):
        parse_public_key(der_seq(der_oid(EC_OID)) + der_tlv(0x03, b""))
    bad_rsa = der_seq(der_oid("1.2.840.113549.1.1.1")) + der_tlv(0x03, b"\x00" + der_int(5))
    with pytest.raises(CertificateError, match="invalid RSA public key"):
        parse_public_key(bad_rsa)


def test_load_certificates_pem_bundle_and_der() -> None:
    first = build_cert(serial=1)
    second = build_cert(serial=2, subject={"CN": "second.example"})
    bundle = to_pem(first) + "\nsome text\n" + to_pem(second)
    certs = load_certificates(bundle.encode("ascii"))
    assert [cert.serial for cert in certs] == [1, 2]
    assert len(load_certificates(first)) == 1


def test_load_certificates_errors() -> None:
    with pytest.raises(CertificateError, match="empty input"):
        load_certificates(b"   \n")
    with pytest.raises(CertificateError, match="not a single DER certificate"):
        load_certificates(der_int(5))
    with pytest.raises(CertificateError, match="not a single DER certificate"):
        load_certificates(build_cert() + b"\x00")
    with pytest.raises(CertificateError, match="invalid PEM base64"):
        load_certificates(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")


def test_parse_der_structure_errors() -> None:
    with pytest.raises(CertificateError, match="truncated DER"):
        parse_der(build_cert()[:-5])
    with pytest.raises(CertificateError, match="invalid certificate structure"):
        parse_der(der_seq(der_int(1), der_int(2)))
    minimal = der_seq(
        der_seq(),
        der_seq(der_oid(SHA256_RSA)),
        der_tlv(0x03, b"\x00\x01"),
    )
    with pytest.raises(CertificateError, match="incomplete TBSCertificate"):
        parse_der(minimal)
    bad_sig = der_seq(der_seq(), der_seq(der_int(1)), der_tlv(0x03, b"\x00\x01"))
    with pytest.raises(CertificateError, match="invalid signature algorithm"):
        parse_der(bad_sig)


def test_der_helpers_edge_cases() -> None:
    assert x509._decode_oid(b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b") == SHA256_RSA
    assert x509._decode_oid(b"\x88\x37\x03") == "2.999.3"
    with pytest.raises(CertificateError, match="empty OID"):
        x509._decode_oid(b"")
    with pytest.raises(CertificateError, match="truncated OID"):
        x509._decode_oid(b"\x2a\x86")
    with pytest.raises(CertificateError, match="empty INTEGER"):
        x509._decode_integer(b"")
    with pytest.raises(CertificateError, match="truncated DER value"):
        x509._read_tlv(b"", 0)
    with pytest.raises(CertificateError, match="truncated DER length"):
        x509._read_tlv(b"\x30", 0)
    with pytest.raises(CertificateError, match="truncated DER value"):
        x509._read_tlv(b"\x30\x05ab", 0)
    with pytest.raises(CertificateError, match="unsupported DER length"):
        x509._read_tlv(b"\x30\x80\x00", 0)
    assert x509._read_tlv(b"\x30\x02ab", 0) == (0x30, b"ab", 4)


def test_time_decoding_errors() -> None:
    assert x509._decode_time(0x17, b"490101000000Z") == datetime(2049, 1, 1, tzinfo=timezone.utc)
    assert x509._decode_time(0x17, b"500101000000Z") == datetime(1950, 1, 1, tzinfo=timezone.utc)
    assert x509._decode_time(0x17, b"2601151200Z") == datetime(
        2026, 1, 15, 12, 0, tzinfo=timezone.utc
    )
    with pytest.raises(CertificateError, match="invalid certificate time"):
        x509._decode_time(0x17, b"\xff\xff")
    with pytest.raises(CertificateError, match="invalid UTCTime"):
        x509._decode_time(0x17, b"not-a-time")
    with pytest.raises(CertificateError, match="invalid certificate time"):
        x509._decode_time(0x17, b"261301000000Z")
    with pytest.raises(CertificateError, match="invalid GeneralizedTime"):
        x509._decode_time(0x18, b"20260101000000")
    with pytest.raises(CertificateError, match="unsupported certificate time tag"):
        x509._decode_time(0x04, b"2026")
