"""Tests for the cert-audit command line interface."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cert_builder import build_cert, rsa_spki, to_pem

from cert_audit.cli import main


def test_cli_outputs_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    valid = tmp_path / "valid.pem"
    valid.write_text(to_pem(build_cert()), encoding="ascii")
    expiring = tmp_path / "expiring.pem"
    expiring.write_text(
        to_pem(build_cert(serial=9, not_after=datetime(2027, 1, 1, tzinfo=timezone.utc))),
        encoding="ascii",
    )
    exit_code = main(
        [str(valid), str(expiring), "--now", "2026-12-16T00:00:00Z", "--expiry-days", "10"]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["checked_at"] == "2026-12-16T00:00:00Z"
    assert report["options"]["expiry_days"] == 10
    assert report["summary"]["certificates"] == 2
    assert report["summary"]["by_status"]["valid"] == 2
    assert report["summary"]["findings"] == 0


def test_cli_weak_key_and_default_now(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "weak.pem"
    path.write_text(to_pem(build_cert(spki=rsa_spki(1024))), encoding="ascii")
    exit_code = main([str(path), "--now", "2026-12-16T00:00:00Z", "--min-rsa-bits", "4096"])
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["summary"]["findings"] == 1
    assert report["findings"][0]["rule"] == "weak_public_key"
    assert report["findings"][0]["severity"] == "medium"


def test_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main([str(tmp_path / "missing.pem")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "error: cannot read" in captured.err

    valid = tmp_path / "valid.pem"
    valid.write_text(to_pem(build_cert()), encoding="ascii")
    assert main([str(valid), "--now", "yesterday"]) == 2
    captured = capsys.readouterr()
    assert "invalid --now timestamp" in captured.err

    assert main([str(valid), "--now", "2026-12-16T00:00:00Z", "--expiry-days", "-1"]) == 2
    captured = capsys.readouterr()
    assert "expiry-days must be zero or positive" in captured.err

    bad = tmp_path / "bad.der"
    bad.write_bytes(b"\x02\x01\x05")
    assert main([str(bad)]) == 2
    captured = capsys.readouterr()
    assert "error: not a single DER certificate" in captured.err
