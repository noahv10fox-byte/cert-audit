"""Minimal stdlib-only DER and X.509 certificate parser."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone


class CertificateError(ValueError):
    """Raised when bytes cannot be parsed as an X.509 certificate."""


@dataclass(frozen=True)
class PublicKey:
    """Public key summary extracted from SubjectPublicKeyInfo."""

    type: str
    bits: int | None
    curve: str | None = None


@dataclass(frozen=True)
class Certificate:
    """Fields used by the certificate audit."""

    subject: tuple[tuple[str, str], ...]
    issuer: tuple[tuple[str, str], ...]
    serial: int
    not_before: datetime
    not_after: datetime
    signature_oid: str
    signature_algorithm: str
    signature_status: str
    tbs_signature_oid: str
    public_key: PublicKey
    dns_names: tuple[str, ...]
    ip_addresses: tuple[str, ...]
    has_san: bool
    fingerprint_sha256: str


SIGNATURE_ALGORITHMS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "weak"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "weak"),
    "1.2.840.113549.1.1.10": ("rsassaPss", "strong"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "strong"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "strong"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "strong"),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", "strong"),
    "1.2.840.10040.4.3": ("dsaWithSHA1", "weak"),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "weak"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "strong"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "strong"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "strong"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "strong"),
    "1.3.101.112": ("Ed25519", "strong"),
    "1.3.101.113": ("Ed448", "strong"),
}

NAME_LABELS: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}

CURVES: dict[str, tuple[str, int]] = {
    "1.2.840.10045.3.1.1": ("secp192r1", 192),
    "1.3.132.0.33": ("secp224r1", 224),
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}

RSA_OID = "1.2.840.113549.1.1.1"
EC_OID = "1.2.840.10045.2.1"
DSA_OID = "1.2.840.10040.4.1"
ED25519_OID = "1.3.101.112"
ED448_OID = "1.3.101.113"
SAN_OID = "2.5.29.17"

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL)
_UTC_RE = re.compile(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$")
_GENERALIZED_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$")


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise CertificateError("truncated DER value")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise CertificateError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise CertificateError("unsupported DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise CertificateError("truncated DER value")
    return tag, data[offset : offset + length], offset + length


def _children(data: bytes) -> list[tuple[int, bytes, bytes]]:
    items: list[tuple[int, bytes, bytes]] = []
    offset = 0
    while offset < len(data):
        tag, value, next_offset = _read_tlv(data, offset)
        items.append((tag, value, data[offset:next_offset]))
        offset = next_offset
    return items


def _decode_oid(value: bytes) -> str:
    if not value:
        raise CertificateError("empty OID")
    numbers: list[int] = []
    current = 0
    continued = False
    for byte in value:
        current = (current << 7) | (byte & 0x7F)
        continued = bool(byte & 0x80)
        if not continued:
            numbers.append(current)
            current = 0
    if continued or not numbers:
        raise CertificateError("truncated OID")
    first_value = numbers[0]
    if first_value < 40:
        first_arc, second_arc = 0, first_value
    elif first_value < 80:
        first_arc, second_arc = 1, first_value - 40
    else:
        first_arc, second_arc = 2, first_value - 80
    parts = [first_arc, second_arc, *numbers[1:]]
    return ".".join(str(part) for part in parts)


def _decode_integer(value: bytes) -> int:
    if not value:
        raise CertificateError("empty INTEGER")
    return int.from_bytes(value, "big", signed=True)


def _decode_string(tag: int, value: bytes) -> str:
    if tag == 0x1E:
        return value.decode("utf-16-be", errors="replace")
    if tag == 0x1C:
        return value.decode("utf-32-be", errors="replace")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.decode("latin-1")


def _decode_time(tag: int, value: bytes) -> datetime:
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CertificateError("invalid certificate time") from exc
    try:
        if tag == 0x17:
            match = _UTC_RE.match(text)
            if match is None:
                raise CertificateError("invalid UTCTime")
            year, month, day, hour, minute = (int(part) for part in match.groups()[:5])
            second = int(match.group(6) or 0)
            year += 2000 if year < 50 else 1900
            return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        if tag == 0x18:
            match = _GENERALIZED_RE.match(text)
            if match is None:
                raise CertificateError("invalid GeneralizedTime")
            year, month, day, hour, minute, second = (int(part) for part in match.groups())
            return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except CertificateError:
        raise
    except ValueError as exc:
        raise CertificateError(f"invalid certificate time: {text}") from exc
    raise CertificateError("unsupported certificate time tag")


def _parse_name(value: bytes) -> tuple[tuple[str, str], ...]:
    attributes: list[tuple[str, str]] = []
    for tag, rdn_set, _ in _children(value):
        if tag != 0x31:
            continue
        for set_tag, attribute, _ in _children(rdn_set):
            if set_tag != 0x30:
                continue
            parts = _children(attribute)
            if len(parts) < 2 or parts[0][0] != 0x06:
                continue
            attributes.append((_decode_oid(parts[0][1]), _decode_string(parts[1][0], parts[1][1])))
    return tuple(attributes)


def format_name(attributes: tuple[tuple[str, str], ...]) -> str:
    """Format a parsed distinguished name as ``CN=..., O=...``."""

    return ", ".join(f"{NAME_LABELS.get(oid, oid)}={value}" for oid, value in attributes)


def parse_public_key(spki_value: bytes) -> PublicKey:
    """Extract the key type and size from a SubjectPublicKeyInfo value."""

    items = _children(spki_value)
    if len(items) < 2 or items[0][0] != 0x30 or items[1][0] != 0x03:
        raise CertificateError("invalid SubjectPublicKeyInfo")
    algorithm = _children(items[0][1])
    if not algorithm or algorithm[0][0] != 0x06:
        raise CertificateError("invalid public key algorithm")
    algorithm_oid = _decode_oid(algorithm[0][1])
    bit_value = items[1][1]
    if len(bit_value) < 2:
        raise CertificateError("empty public key bit string")
    key_bytes = bit_value[1:]
    if algorithm_oid == RSA_OID:
        outer = _children(key_bytes)
        if len(outer) != 1 or outer[0][0] != 0x30:
            raise CertificateError("invalid RSA public key")
        parts = _children(outer[0][1])
        if len(parts) < 2 or parts[0][0] != 0x02:
            raise CertificateError("invalid RSA public key")
        return PublicKey("RSA", _decode_integer(parts[0][1]).bit_length())
    if algorithm_oid == EC_OID:
        curve_name = "unknown"
        bits: int | None = None
        if len(algorithm) > 1 and algorithm[1][0] == 0x06:
            curve_oid = _decode_oid(algorithm[1][1])
            curve_name = curve_oid or "unknown"
            entry = CURVES.get(curve_oid)
            if entry is not None:
                curve_name, bits = entry
        return PublicKey("EC", bits, curve_name)
    if algorithm_oid == ED25519_OID:
        return PublicKey("Ed25519", 256)
    if algorithm_oid == ED448_OID:
        return PublicKey("Ed448", 456)
    if algorithm_oid == DSA_OID:
        if len(algorithm) > 1 and algorithm[1][0] == 0x30:
            params = _children(algorithm[1][1])
            if params and params[0][0] == 0x02:
                return PublicKey("DSA", _decode_integer(params[0][1]).bit_length())
        return PublicKey("DSA", None)
    return PublicKey(algorithm_oid, None)


def _parse_san(extn_value: bytes) -> tuple[tuple[str, ...], tuple[str, ...]]:
    items = _children(extn_value)
    if not items or items[0][0] != 0x30:
        raise CertificateError("invalid subjectAltName extension")
    dns_names: list[str] = []
    ip_addresses: list[str] = []
    for tag, value, _ in _children(items[0][1]):
        if tag == 0x82:
            dns_names.append(value.decode("latin-1"))
        elif tag == 0x87:
            try:
                ip_addresses.append(str(ipaddress.ip_address(value)))
            except ValueError:
                continue
    return tuple(dns_names), tuple(ip_addresses)


def _parse_extensions(
    fields: list[tuple[int, bytes, bytes]],
) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    dns_names: tuple[str, ...] = ()
    ip_addresses: tuple[str, ...] = ()
    has_san = False
    for tag, value, _ in fields:
        if tag != 0xA3:
            continue
        explicit = _children(value)
        if not explicit or explicit[0][0] != 0x30:
            continue
        for ext_tag, ext_value, _ in _children(explicit[0][1]):
            if ext_tag != 0x30:
                continue
            ext_items = _children(ext_value)
            if len(ext_items) < 2 or ext_items[0][0] != 0x06:
                continue
            oid = _decode_oid(ext_items[0][1])
            octet = next((item for item in ext_items[1:] if item[0] == 0x04), None)
            if oid == SAN_OID and octet is not None:
                has_san = True
                dns_names, ip_addresses = _parse_san(octet[1])
    return dns_names, ip_addresses, has_san


def parse_der(data: bytes) -> Certificate:
    """Parse one DER-encoded X.509 certificate."""

    tag, value, end = _read_tlv(data, 0)
    if tag != 0x30 or end != len(data):
        raise CertificateError("not a single DER certificate")
    outer = _children(value)
    if len(outer) < 3 or outer[0][0] != 0x30 or outer[1][0] != 0x30:
        raise CertificateError("invalid certificate structure")
    tbs = _children(outer[0][1])
    signature_algorithm_field = _children(outer[1][1])
    if not signature_algorithm_field or signature_algorithm_field[0][0] != 0x06:
        raise CertificateError("invalid signature algorithm")
    signature_oid = _decode_oid(signature_algorithm_field[0][1])
    index = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if len(tbs) < index + 6:
        raise CertificateError("incomplete TBSCertificate")
    expected = (0x02, 0x30, 0x30, 0x30, 0x30, 0x30)
    actual = tuple(item[0] for item in tbs[index : index + 6])
    if actual != expected:
        raise CertificateError("unexpected TBSCertificate field")
    serial = _decode_integer(tbs[index][1])
    tbs_algorithm = _children(tbs[index + 1][1])
    if not tbs_algorithm or tbs_algorithm[0][0] != 0x06:
        raise CertificateError("invalid TBS signature algorithm")
    tbs_signature_oid = _decode_oid(tbs_algorithm[0][1])
    validity = _children(tbs[index + 3][1])
    if len(validity) < 2:
        raise CertificateError("invalid validity")
    not_before = _decode_time(validity[0][0], validity[0][1])
    not_after = _decode_time(validity[1][0], validity[1][1])
    issuer = _parse_name(tbs[index + 2][1])
    subject = _parse_name(tbs[index + 4][1])
    public_key = parse_public_key(tbs[index + 5][1])
    dns_names, ip_addresses, has_san = _parse_extensions(tbs[index + 6 :])
    name, status = SIGNATURE_ALGORITHMS.get(signature_oid, (signature_oid, "unknown"))
    return Certificate(
        subject=subject,
        issuer=issuer,
        serial=serial,
        not_before=not_before,
        not_after=not_after,
        signature_oid=signature_oid,
        signature_algorithm=name,
        signature_status=status,
        tbs_signature_oid=tbs_signature_oid,
        public_key=public_key,
        dns_names=dns_names,
        ip_addresses=ip_addresses,
        has_san=has_san,
        fingerprint_sha256=hashlib.sha256(data).hexdigest(),
    )


def load_certificates(data: bytes) -> list[Certificate]:
    """Load all certificates from PEM blocks or one DER certificate."""

    blocks = PEM_RE.findall(data.decode("ascii", errors="ignore"))
    if blocks:
        certificates: list[Certificate] = []
        for block in blocks:
            try:
                der = base64.b64decode("".join(block.split()), validate=True)
            except (ValueError, binascii.Error) as exc:
                raise CertificateError(f"invalid PEM base64: {exc}") from exc
            certificates.append(parse_der(der))
        return certificates
    stripped = data.strip()
    if not stripped:
        raise CertificateError("empty input")
    return [parse_der(stripped)]
