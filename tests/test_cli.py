import json
from pathlib import Path

import pytest

from miscfghunter.cli import EXIT_FINDINGS, EXIT_OK, main

FIX = Path(__file__).parent / "fixtures"
SNAP = str(FIX / "snapshot.json")


def test_scan_fails_on_high(capsys):
    assert main(["scan", SNAP, "--fail-severity", "high"]) == EXIT_FINDINGS


def test_scan_json_parses(capsys):
    main(["scan", SNAP, "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data and "effective_exposure" in data[0]


def test_scan_sarif_valid(capsys):
    main(["scan", SNAP, "--sarif"])
    d = json.loads(capsys.readouterr().out)
    assert d["version"] == "2.1.0"


def test_plan_output(capsys):
    assert main(["plan", SNAP]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Remediation plan" in out
    assert "1." in out


def test_baseline_then_clean(tmp_path, capsys):
    bl = tmp_path / "bl.json"
    main(["baseline", SNAP, "-o", str(bl)])
    capsys.readouterr()
    rc = main(["scan", SNAP, "--baseline", str(bl), "--fail-severity", "info"])
    assert rc == EXIT_OK


def test_info_floor_still_reports_but_may_pass(capsys):
    rc = main(["scan", SNAP, "--fail-severity", "critical"])
    # there IS a critical (public unencrypted db) so this fails
    assert rc == EXIT_FINDINGS


def test_version():
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
