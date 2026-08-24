"""CLI. Exit codes: 0 clean, 2 findings at/above --fail-severity, 1 error."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import Baseline, Finding, evaluate
from .loader import load_snapshot
from .model import Severity
from .report import remediation_plan, render_json, render_sarif, render_text

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2


def _filter_severity(findings: list[Finding], floor: str) -> list[Finding]:
    threshold = Severity[floor.upper()]
    return [f for f in findings if f.severity.value >= threshold.value]


def cmd_scan(a: argparse.Namespace) -> int:
    snap = load_snapshot(a.snapshot)
    findings = evaluate(snap)
    if a.baseline and Path(a.baseline).exists():
        findings = Baseline.load(a.baseline).new_only(findings)
    gating = _filter_severity(findings, a.fail_severity)
    if a.json:
        print(render_json(findings))
    elif a.sarif:
        print(render_sarif(findings))
    elif a.plan:
        print(remediation_plan(findings))
    else:
        print(render_text(findings, use_color=sys.stdout.isatty()))
    return EXIT_FINDINGS if gating else EXIT_OK


def cmd_baseline(a: argparse.Namespace) -> int:
    findings = evaluate(load_snapshot(a.snapshot))
    bl = Baseline.load(a.output) if Path(a.output).exists() else Baseline()
    for f in findings:
        bl.accept(f, a.reason)
    bl.save(a.output)
    print(f"accepted {len(findings)} finding(s) -> {a.output} ({len(bl)} total)")
    return EXIT_OK


def cmd_plan(a: argparse.Namespace) -> int:
    print(remediation_plan(evaluate(load_snapshot(a.snapshot))))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="miscfghunter", description=__doc__)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a snapshot for misconfigurations")
    s.add_argument("snapshot")
    s.add_argument("--baseline")
    s.add_argument("--fail-severity", default="high",
                   choices=[x.name.lower() for x in Severity])
    g = s.add_mutually_exclusive_group()
    g.add_argument("--json", action="store_true")
    g.add_argument("--sarif", action="store_true")
    g.add_argument("--plan", action="store_true", help="print a remediation plan")
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("baseline", help="accept current findings")
    b.add_argument("snapshot")
    b.add_argument("-o", "--output", default=".miscfg-baseline.json")
    b.add_argument("--reason", default="accepted at baseline time")
    b.set_defaults(func=cmd_baseline)

    pl = sub.add_parser("plan", help="print a prioritized remediation plan")
    pl.add_argument("snapshot")
    pl.set_defaults(func=cmd_plan)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rc: int = args.func(args)
        return rc
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
