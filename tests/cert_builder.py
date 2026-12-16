"""Build DER-encoded test certificates without external tools."""

from __future__ import annotations

import base64
import ipaddress
from datetime import datetime, timezone

NAME_OIDS = {"CN": "2.5.4.3", "O": "2.5.4.10", "OU": "2.5.4.11", "C": "2.5.4.6"}
SHA256_RSA = "1.2.840.113549.1.1.11"
SHA1_RSA = "1.2.840.113549.1.1.5"
MD5_RSA = "1.2.840.113549.1.1.4"
RSA_OID = "1.2.840.113549.1.1.1"
EC_OID = "1.2.840.10045.2.1"
DSA_OID = "1.2.840.10040.4.1"
P256_OID = "1.2.840.10045.3.1.7"
P224_OID = "1.3.132.0.33"
P192_OID = "1.2.840.10045.3.1.1"
P384_OID = "1.3.132.0.34"
P521_OID = "1.3.132.0.35"
ED25519_OID = "1.3.101.112"
ED448_OID = "1.3.101.113"
DEFAULT_NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
DEFAULT_NOT_AFTER = datetime(2027, 6, 1, tzinfo=timezone.utc)


def der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + der_length(len(value)) + value


def der_seq(*parts: bytes) -> bytes:
    return der_tlv(0x30, b"".join(parts))


def der_oid(oid: str) -> bytes:
    parts = [int(part) for part in oid.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return der_tlv(0x06, bytes(body))


def der_int(number: int) -> bytes:
    raw = number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def der_time(moment: datetime, generalized: bool = False) -> bytes:
    if generalized:
        return der_tlv(0x18, moment.strftime("%Y%m%d%H%M%SZ").encode("ascii"))
    return der_tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def der_name(attributes: dict[str, str]) -> bytes:
    parts: list[bytes] = []
    for key, value in attributes.items():
        oid = NAME_OIDS.get(key, key)
        encoded = der_tlv(0x0C, value.encode("utf-8"))
        parts.append(der_tlv(0x31, der_seq(der_oid(oid), encoded)))
    return der_seq(*parts)


def _bit_string(key: bytes) -> bytes:
    return der_tlv(0x03, b"\x00" + key)


def rsa_spki(bits: int = 2048) -> bytes:
    modulus = (1 << (bits - 1)) | 1
    rsa_key = der_seq(der_int(modulus), der_int(65537))
    algorithm = der_seq(der_oid(RSA_OID), der_tlv(0x05, b""))
    return der_seq(algorithm, _bit_string(rsa_key))


def ec_spki(curve_oid: str = P256_OID, with_params: bool = True) -> bytes:
    if with_params:
        algorithm = der_seq(der_oid(EC_OID), der_oid(curve_oid))
    else:
        algorithm = der_seq(der_oid(EC_OID))
    return der_seq(algorithm, _bit_string(b"\x04" + b"\x01" * 64))


def ed25519_spki() -> bytes:
    return der_seq(der_seq(der_oid(ED25519_OID)), _bit_string(b"\x02" * 32))


def ed448_spki() -> bytes:
    return der_seq(der_seq(der_oid(ED448_OID)), _bit_string(b"\x02" * 57))


def dsa_spki(bits: int | None = 1024) -> bytes:
    if bits is None:
        algorithm = der_seq(der_oid(DSA_OID))
    else:
        prime = (1 << (bits - 1)) | 1
        params = der_seq(der_int(prime), der_int(160), der_int(1234567))
        algorithm = der_seq(der_oid(DSA_OID), params)
    return der_seq(algorithm, _bit_string(b"\x03" * 64))


def unknown_spki(oid: str = "1.2.3.4.5") -> bytes:
    return der_seq(der_seq(der_oid(oid)), _bit_string(b"\x04" * 16))


def der_san(dns_names: list[str], ips: list[str]) -> bytes:
    entries = b""
    for name in dns_names:
        entries += der_tlv(0x82, name.encode("utf-8"))
    for ip in ips:
        entries += der_tlv(0x87, ipaddress.ip_address(ip).packed)
    return der_seq(der_oid("2.5.29.17"), der_tlv(0x04, der_seq(entries)))


def build_cert(
    *,
    subject: dict[str, str] | None = None,
    issuer: dict[str, str] | None = None,
    serial: int = 4097,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    signature_oid: str = SHA256_RSA,
    tbs_signature_oid: str | None = None,
    spki: bytes | None = None,
    san_dns: list[str] | None = None,
    san_ips: list[str] | None = None,
    include_san: bool = True,
    include_extensions: bool = True,
    generalized_time: bool = False,
) -> bytes:
    subject_attrs = subject if subject is not None else {"CN": "example.test"}
    issuer_attrs = issuer if issuer is not None else {"CN": "Test CA"}
    dns_names = ["example.test"] if san_dns is None else san_dns
    validity = der_seq(
        der_time(not_before or DEFAULT_NOT_BEFORE, generalized_time),
        der_time(not_after or DEFAULT_NOT_AFTER, generalized_time),
    )
    tbs_parts = [
        der_tlv(0xA0, der_int(2)),
        der_int(serial),
        der_seq(der_oid(tbs_signature_oid or signature_oid), der_tlv(0x05, b"")),
        der_name(issuer_attrs),
        validity,
        der_name(subject_attrs),
        spki if spki is not None else rsa_spki(2048),
    ]
    if include_extensions:
        extensions = [der_seq(der_oid("2.5.29.19"), der_tlv(0x04, der_seq()))]
        if include_san:
            extensions.append(der_san(dns_names, san_ips or []))
        tbs_parts.append(der_tlv(0xA3, der_seq(*extensions)))
    tbs = der_seq(*tbs_parts)
    algorithm = der_seq(der_oid(signature_oid), der_tlv(0x05, b""))
    return der_seq(tbs, algorithm, _bit_string(b"\xaa" * 16))


def to_pem(der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index : index + 64] for index in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"
