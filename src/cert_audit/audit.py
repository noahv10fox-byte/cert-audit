"""Audit parsed X.509 certificates and build a JSON report."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cert_audit import __version__
from cert_audit.x509 import (
    Certificate,
    CertificateError,
    format_name,
    load_certificates,
)

CERT_SUFFIXES = (".pem", ".crt", ".cer", ".der")
_NOW_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})?(?:\.(\d+))?"
    r"(Z|[+-]\d{2}:?\d{2})?$"
)


class InputError(Exception):
    """Raised when inputs or options cannot be processed."""


@dataclass(frozen=True)
class AuditOptions:
    """Audit settings."""

    now: datetime
    expiring_days: int = 30
    min_rsa_bits: int = 2048
    min_ec_bits: int = 256


def format_time(moment: datetime) -> str:
    """Format an aware datetime as UTC with seconds."""

    utc = moment.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_now(value: str) -> datetime:
    """Parse an ISO-8601 timestamp for ``--now``."""

    match = _NOW_RE.match(value.strip())
    if match is None:
        raise InputError(f"invalid --now timestamp: {value!r}")
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    micro = int((fraction or "0").ljust(6, "0")[:6])
    try:
        parsed = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second or 0), micro
        )
    except ValueError as exc:
        raise InputError(f"invalid --now timestamp: {value!r}") from exc
    offset = timezone.utc
    if zone and zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:4])
        if hours > 23 or minutes > 59:
            raise InputError(f"invalid --now timestamp: {value!r}")
        offset = timezone(sign * timedelta(hours=hours, minutes=minutes))
    return parsed.replace(tzinfo=offset).astimezone(timezone.utc)


def dns_name_problem(name: str) -> str | None:
    """Return a reason when a SAN DNS name is malformed, else None."""

    if not name:
        return "is empty"
    if len(name) > 253:
        return "is longer than 253 characters"
    if name.endswith("."):
        return "ends with a dot"
    labels = name.split(".")
    for index, label in enumerate(labels):
        if not label:
            return "contains an empty label"
        if len(label) > 63:
            return "has a label longer than 63 characters"
        if label.startswith("-") or label.endswith("-"):
            return "has a label that starts or ends with a hyphen"
        if "*" in label:
            if label != "*" or index != 0 or len(labels) < 2:
                return "contains a misplaced wildcard"
        elif not all(character.isalnum() or character == "-" for character in label):
            return "contains invalid characters"
    return None


def _finding(rule: str, severity: str, detail: str) -> dict[str, str]:
    return {"rule": rule, "severity": severity, "detail": detail}


def audit_certificate(cert: Certificate, options: AuditOptions) -> tuple[list[dict[str, str]], str]:
    """Audit one certificate and return ``(findings, status)``."""

    findings: list[dict[str, str]] = []
    if cert.signature_status == "weak":
        findings.append(
            _finding(
                "weak_signature_algorithm",
                "high",
                f"certificate is signed with {cert.signature_algorithm}",
            )
        )
    elif cert.signature_status == "unknown":
        findings.append(
            _finding(
                "unknown_signature_algorithm",
                "low",
                f"unrecognized signature algorithm OID {cert.signature_oid}",
            )
        )
    if cert.signature_oid != cert.tbs_signature_oid:
        findings.append(
            _finding(
                "signature_algorithm_mismatch",
                "high",
                f"outer signature OID {cert.signature_oid} differs from "
                f"tbsCertificate signature OID {cert.tbs_signature_oid}",
            )
        )

    key = cert.public_key
    if key.type == "RSA" and key.bits is not None:
        if key.bits < options.min_rsa_bits:
            severity = "high" if key.bits < 1024 else "medium"
            findings.append(
                _finding(
                    "weak_public_key",
                    severity,
                    f"RSA key is {key.bits} bits (minimum {options.min_rsa_bits})",
                )
            )
    elif key.type == "EC":
        if key.bits is None:
            findings.append(
                _finding(
                    "unknown_public_key_curve",
                    "medium",
                    f"EC curve {key.curve or 'unknown'} is not recognized",
                )
            )
        elif key.bits < options.min_ec_bits:
            severity = "high" if key.bits < 224 else "medium"
            findings.append(
                _finding(
                    "weak_public_key",
                    severity,
                    f"EC key uses {key.curve} ({key.bits} bits, minimum {options.min_ec_bits})",
                )
            )
    elif key.type == "DSA":
        if key.bits is not None and key.bits < 2048:
            severity = "high" if key.bits < 1024 else "medium"
            findings.append(_finding("weak_public_key", severity, f"DSA key is {key.bits} bits"))
    elif key.type not in ("Ed25519", "Ed448"):
        findings.append(
            _finding(
                "unsupported_public_key_algorithm",
                "high",
                f"unsupported public key algorithm {key.type}",
            )
        )

    now = options.now.astimezone(timezone.utc)
    if now < cert.not_before:
        status = "not_yet_valid"
        findings.append(
            _finding(
                "certificate_not_yet_valid",
                "medium",
                f"certificate is valid from {format_time(cert.not_before)}",
            )
        )
    elif now > cert.not_after:
        status = "expired"
        findings.append(
            _finding(
                "certificate_expired",
                "high",
                f"certificate expired on {format_time(cert.not_after)}",
            )
        )
    elif cert.not_after - now <= timedelta(days=options.expiring_days):
        status = "expiring_soon"
        days = (cert.not_after - now).days
        findings.append(
            _finding(
                "certificate_expiring_soon",
                "medium",
                f"certificate expires in {days} days on {format_time(cert.not_after)}",
            )
        )
    else:
        status = "valid"

    common_names = [value for oid, value in cert.subject if oid == "2.5.4.3"]
    for common_name in common_names:
        if not common_name.strip():
            findings.append(_finding("malformed_subject_name", "medium", "subject CN is empty"))
        elif len(common_name) > 64:
            findings.append(
                _finding(
                    "long_subject_name",
                    "medium",
                    f"subject CN is {len(common_name)} characters (maximum 64)",
                )
            )
    if not common_names and not cert.dns_names and not cert.ip_addresses:
        findings.append(
            _finding(
                "missing_subject_name",
                "medium",
                "certificate has neither a CN nor a SAN name",
            )
        )
    if not cert.has_san:
        findings.append(
            _finding(
                "missing_san_extension",
                "low",
                "certificate has no subjectAltName extension",
            )
        )
    for name in cert.dns_names:
        problem = dns_name_problem(name)
        if problem is not None:
            findings.append(
                _finding("malformed_dns_name", "medium", f"SAN DNS name {name!r} {problem}")
            )
    return findings, status


def _collect_paths(paths: list[Path]) -> list[Path]:
    collected: list[Path] = []
    for path in paths:
        if path.is_dir():
            collected.extend(
                sorted(
                    item
                    for item in path.iterdir()
                    if item.is_file()
                    and not item.name.startswith(".")
                    and item.suffix.lower() in CERT_SUFFIXES
                )
            )
        else:
            collected.append(path)
    return collected


def analyze_files(paths: list[Path], options: AuditOptions) -> dict[str, Any]:
    """Audit certificate files (PEM, DER, or directories) and build the report."""

    if not paths:
        raise InputError("no certificate paths given")
    if options.expiring_days < 0:
        raise InputError("expiry-days must be zero or positive")
    if options.min_rsa_bits < 1 or options.min_ec_bits < 1:
        raise InputError("minimum key sizes must be positive")
    files = _collect_paths(paths)
    if not files:
        raise InputError("no certificate files found")
    certificates: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    now = options.now.astimezone(timezone.utc)
    for file_path in files:
        try:
            data = file_path.read_bytes()
            parsed = load_certificates(data)
        except OSError as exc:
            errors.append({"path": str(file_path), "error": f"cannot read: {exc}"})
            continue
        except CertificateError as exc:
            errors.append({"path": str(file_path), "error": str(exc)})
            continue
        for index, cert in enumerate(parsed):
            cert_findings, status = audit_certificate(cert, options)
            days_remaining = int((cert.not_after - now).total_seconds() // 86400)
            key = cert.public_key
            certificates.append(
                {
                    "path": str(file_path),
                    "index": index,
                    "subject": format_name(cert.subject),
                    "issuer": format_name(cert.issuer),
                    "serial": str(cert.serial),
                    "not_before": format_time(cert.not_before),
                    "not_after": format_time(cert.not_after),
                    "days_remaining": days_remaining,
                    "signature_algorithm": cert.signature_algorithm,
                    "public_key": {"type": key.type, "bits": key.bits, "curve": key.curve},
                    "dns_names": list(cert.dns_names),
                    "ip_addresses": list(cert.ip_addresses),
                    "sha256": cert.fingerprint_sha256,
                    "status": status,
                    "findings": cert_findings,
                }
            )
            for finding in cert_findings:
                findings.append(
                    {
                        "path": str(file_path),
                        "certificate_index": index,
                        **finding,
                    }
                )
    if not certificates:
        detail = errors[0]["error"] if errors else "no certificates found"
        raise InputError(detail)
    by_status = {"valid": 0, "expiring_soon": 0, "expired": 0, "not_yet_valid": 0}
    by_severity = {"high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for entry in certificates:
        by_status[entry["status"]] += 1
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_rule[finding["rule"]] = by_rule.get(finding["rule"], 0) + 1
    return {
        "tool": "cert-audit",
        "version": __version__,
        "checked_at": format_time(options.now),
        "options": {
            "expiry_days": options.expiring_days,
            "min_rsa_bits": options.min_rsa_bits,
            "min_ec_bits": options.min_ec_bits,
        },
        "certificates": certificates,
        "findings": findings,
        "errors": errors,
        "summary": {
            "files": len(files),
            "certificates": len(certificates),
            "errors": len(errors),
            "by_status": by_status,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
    }
