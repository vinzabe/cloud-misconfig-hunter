"""CLI tests."""
from __future__ import annotations

import json
import os

import pytest

from cmh.cli import build_parser, cmd_list_checks, cmd_scan, main


def _scan_args(**overrides):
    p = build_parser()
    base = ["scan"]
    for k, v in overrides.items():
        if v is True:
            base.append(f"--{k.replace('_', '-')}")
        elif v is False:
            continue
        else:
            base.extend([f"--{k.replace('_', '-')}", str(v)])
    return p.parse_args(base)


def test_list_checks_command(capsys):
    rc = main(["list-checks"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "s3_public_access" in out
    assert "kms_key_rotation" in out


def test_scan_markdown_output(aws, capsys):
    args = _scan_args(format="markdown")
    rc = cmd_scan(args, aws=aws)
    out = capsys.readouterr().out
    assert rc == 0
    assert "# Cloud Misconfig Scan Report" in out


def test_scan_json_output(aws, capsys):
    args = _scan_args(format="json")
    rc = cmd_scan(args, aws=aws)
    out = capsys.readouterr().out
    assert rc == 0
    obj = json.loads(out)
    assert "findings" in obj
    assert "by_severity" in obj


def test_scan_sarif_output(aws, capsys):
    args = _scan_args(format="sarif")
    rc = cmd_scan(args, aws=aws)
    out = capsys.readouterr().out
    obj = json.loads(out)
    assert obj["version"] == "2.1.0"
    assert rc == 0


def test_scan_writes_to_file(aws, tmp_path):
    out_path = tmp_path / "out.json"
    args = _scan_args(format="json", out=str(out_path))
    rc = cmd_scan(args, aws=aws)
    assert rc == 0
    assert out_path.exists()
    obj = json.loads(out_path.read_text())
    assert "findings" in obj


def test_fail_on_threshold_exits_nonzero(aws, seeded_open_sg, tmp_path):
    out_path = tmp_path / "r.json"
    args = _scan_args(format="json", fail_on="high", out=str(out_path))
    rc = cmd_scan(args, aws=aws)
    assert rc == 2  # SG open ssh is HIGH


def test_fail_on_threshold_passes_when_below(aws, tmp_path):
    out_path = tmp_path / "r.json"
    args = _scan_args(format="json", fail_on="critical",
                      out=str(out_path))
    rc = cmd_scan(args, aws=aws)
    assert rc == 0  # nothing critical


def test_explain_annotates_findings(aws, seeded_s3_public, tmp_path):
    out_path = tmp_path / "r.json"
    args = _scan_args(format="json", explain=True, out=str(out_path))
    # No LLM env set -> heuristic explainer.
    rc = cmd_scan(args, aws=aws)
    assert rc == 0
    obj = json.loads(out_path.read_text())
    annotated = [
        f for f in obj["findings"]
        if "blast_radius" in f.get("metadata", {})
    ]
    assert annotated
    assert all("exposure" in f["metadata"]["blast_radius"]
               for f in annotated)


def test_build_parser_requires_subcommand():
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


def test_main_unknown_subcommand_exits():
    with pytest.raises(SystemExit):
        main(["frobnicate"])


def test_list_checks_function_direct(capsys):
    cmd_list_checks(None)
    out = capsys.readouterr().out
    lines = [l for l in out.strip().split("\n") if l]
    assert len(lines) >= 8
