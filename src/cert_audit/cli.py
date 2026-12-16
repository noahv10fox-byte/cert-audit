"""Command line interface for cert-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from cert_audit import __version__
from cert_audit.audit import AuditOptions, InputError, analyze_files, parse_now


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cert-audit",
        description="Audit local X.509 certificates for expiry, weak crypto and bad names.",
    )
    parser.add_argument("paths", nargs="+", type=Path, help="PEM/DER certificate files or folders")
    parser.add_argument(
        "--expiry-days",
        type=int,
        default=30,
        help="Report certificates expiring within this many days (default: %(default)s)",
    )
    parser.add_argument(
        "--min-rsa-bits",
        type=int,
        default=2048,
        help="Minimum RSA key size in bits (default: %(default)s)",
    )
    parser.add_argument(
        "--min-ec-bits",
        type=int,
        default=256,
        help="Minimum EC key size in bits (default: %(default)s)",
    )
    parser.add_argument("--now", help="Reference time in ISO-8601 (default: current UTC time)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        now = parse_now(args.now) if args.now else datetime.now(timezone.utc)
        options = AuditOptions(
            now=now,
            expiring_days=args.expiry_days,
            min_rsa_bits=args.min_rsa_bits,
            min_ec_bits=args.min_ec_bits,
        )
        report = analyze_files(list(args.paths), options)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0
