"""Report writer tests."""
from __future__ import annotations

import json

from cmh.report import Report
from cmh.scanner import Finding, ScanResult, Severity


def _make_result():
    r = ScanResult()
    r.findings.extend([
        Finding.make("s3_public_access", "s3://b1",
                     "bucket b1 public", Severity.HIGH,
                     detail="grant to AllUsers",
                     remediation="enable PAB"),
        Finding.make("kms_key_rotation", "kms:key/abc",
                     "no rotation", Severity.MEDIUM,
                     remediation="enable rotation"),
        Finding.make("ec2_public_ip", "ec2:i-1",
                     "instance has public ip", Severity.LOW),
    ])
    r.checks_run = ["s3_public_access", "kms_key_rotation",
                    "ec2_public_ip"]
    r.finished_at = r.started_at + 1.0
    return r


def test_to_json_round_trip():
    rep = Report(_make_result())
    obj = json.loads(rep.to_json())
    assert obj["by_severity"]["high"] == 1
    assert len(obj["findings"]) == 3


def test_to_markdown_includes_findings():
    rep = Report(_make_result())
    md = rep.to_markdown()
    assert "# Cloud Misconfig Scan Report" in md
    assert "s3://b1" in md
    assert "HIGH" in md
    assert "enable PAB" in md


def test_to_markdown_handles_empty():
    md = Report(ScanResult()).to_markdown()
    assert "No findings" in md


def test_to_sarif_is_valid_json():
    rep = Report(_make_result())
    s = json.loads(rep.to_sarif())
    assert s["version"] == "2.1.0"
    assert s["runs"][0]["tool"]["driver"]["name"] == "cmh"
    assert len(s["runs"][0]["results"]) == 3


def test_sarif_severity_mapping():
    rep = Report(_make_result())
    s = json.loads(rep.to_sarif())
    levels = [r["level"] for r in s["runs"][0]["results"]]
    assert "error" in levels   # HIGH -> error
    assert "warning" in levels  # MEDIUM -> warning
    assert "note" in levels     # LOW -> note


def test_sarif_includes_unique_rules():
    rep = Report(_make_result())
    s = json.loads(rep.to_sarif())
    rule_ids = [r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]]
    assert "s3_public_access" in rule_ids
    assert "kms_key_rotation" in rule_ids
    assert len(rule_ids) == len(set(rule_ids))


def test_markdown_lists_severity_summary():
    md = Report(_make_result()).to_markdown()
    assert "HIGH: 1" in md
    assert "MEDIUM: 1" in md
    assert "LOW: 1" in md


def test_json_findings_have_remediation_fields():
    obj = json.loads(Report(_make_result()).to_json())
    assert any(f["remediation"] for f in obj["findings"])
