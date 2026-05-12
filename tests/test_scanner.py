"""Tests for Scanner / Finding / Severity / ScanResult."""
from __future__ import annotations

import json

import pytest

from cmh.checks import Check
from cmh.scanner import Finding, ScanResult, Scanner, Severity


def test_severity_rank_ordering():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank
    assert Severity.HIGH.rank > Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank > Severity.LOW.rank
    assert Severity.LOW.rank > Severity.INFO.rank


def test_finding_make_assigns_id():
    f = Finding.make("c", "r", "t", Severity.HIGH, detail="d")
    assert len(f.finding_id) == 12
    assert f.severity == Severity.HIGH
    assert f.check_name == "c"
    assert f.detail == "d"


def test_finding_to_dict_round_trip():
    f = Finding.make("c", "r", "t", Severity.MEDIUM, key="value")
    d = f.to_dict()
    assert d["severity"] == "medium"
    assert d["metadata"]["key"] == "value"
    assert json.dumps(d, default=str)


def test_scan_result_by_severity_counts():
    r = ScanResult()
    r.findings.append(Finding.make("a", "r1", "t", Severity.HIGH))
    r.findings.append(Finding.make("a", "r2", "t", Severity.HIGH))
    r.findings.append(Finding.make("b", "r3", "t", Severity.LOW))
    counts = r.by_severity()
    assert counts["high"] == 2
    assert counts["low"] == 1
    assert counts["critical"] == 0


def test_scan_result_critical_count():
    r = ScanResult()
    r.findings.append(Finding.make("a", "r", "t", Severity.CRITICAL))
    r.findings.append(Finding.make("a", "r", "t", Severity.LOW))
    assert r.critical_count() == 1


def test_scanner_uses_default_registry(aws):
    s = Scanner(aws)
    assert len(s.checks) >= 8


def test_scanner_runs_provided_checks_only(aws):
    class _Stub(Check):
        name = "stub"

        def run(self, _aws):
            return [Finding.make("stub", "r", "t", Severity.LOW)]

    res = Scanner(aws, checks=[_Stub()]).scan()
    assert res.checks_run == ["stub"]
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.LOW


def test_scanner_captures_check_exceptions(aws):
    class _Boom(Check):
        name = "boom"

        def run(self, _aws):
            raise RuntimeError("kaboom")

    res = Scanner(aws, checks=[_Boom()]).scan()
    assert res.findings == []
    assert res.errors and "kaboom" in res.errors[0]["error"]
    assert res.errors[0]["check"] == "boom"


def test_scanner_sorts_findings_by_severity_desc(aws):
    class _Multi(Check):
        name = "multi"

        def run(self, _aws):
            return [
                Finding.make("multi", "r1", "low",  Severity.LOW),
                Finding.make("multi", "r2", "crit", Severity.CRITICAL),
                Finding.make("multi", "r3", "med",  Severity.MEDIUM),
            ]

    res = Scanner(aws, checks=[_Multi()]).scan()
    sevs = [f.severity for f in res.findings]
    assert sevs == [Severity.CRITICAL, Severity.MEDIUM, Severity.LOW]


def test_scan_result_to_dict_serialisable(aws):
    res = Scanner(aws).scan()
    d = res.to_dict()
    assert json.dumps(d, default=str)
    assert "by_severity" in d
    assert "findings" in d


def test_scan_result_finished_at_set(aws):
    res = Scanner(aws).scan()
    assert res.finished_at is not None
    assert res.finished_at >= res.started_at
