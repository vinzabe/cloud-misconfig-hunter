"""``python -m cmh.cli`` — scan an account and emit a report.

Usage::

    python -m cmh.cli scan --region us-east-1 --format markdown
    python -m cmh.cli scan --format json --explain
    python -m cmh.cli scan --format sarif --out report.sarif

When ``--explain`` is set and ``LLM_API_KEY``/``LLM_BASE_URL`` are
configured, every finding is annotated with a blast-radius report.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional

from .aws import AWSClient
from .explain import BlastRadiusExplainer
from .report import Report
from .scanner import Scanner, Severity


def _maybe_llm():
    try:
        from .llm_client import LLMClient
    except Exception:
        return None
    if not (os.environ.get("LLM_API_KEY")
            and os.environ.get("LLM_BASE_URL")):
        return None
    try:
        return LLMClient(timeout=180.0)
    except Exception:
        return None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cmh", description="cloud-misconfig-hunter")
    sub = p.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="run all checks")
    scan.add_parser_defaults = None  # type: ignore[attr-defined]
    scan.add_argument("--region", default="us-east-1")
    scan.add_argument("--format", choices=("markdown", "json", "sarif"),
                      default="markdown")
    scan.add_argument("--out", default="-",
                      help="output file path (default stdout)")
    scan.add_argument("--explain", action="store_true",
                      help="annotate findings with LLM blast-radius")
    scan.add_argument("--fail-on", choices=[s.value for s in Severity],
                      default=None,
                      help=("exit non-zero if any finding has at least "
                            "this severity"))
    sub.add_parser("list-checks", help="list registered checks")
    return p


def cmd_scan(args, *, aws: Optional[AWSClient] = None,
             explainer: Optional[BlastRadiusExplainer] = None) -> int:
    aws = aws or AWSClient(region_name=args.region)
    scanner = Scanner(aws)
    result = scanner.scan()
    if args.explain:
        explainer = explainer or BlastRadiusExplainer(llm=_maybe_llm())
        annotated = []
        for f in result.findings:
            rep = explainer.explain(f)
            f.metadata["blast_radius"] = rep.to_dict()
            annotated.append(f)
        result.findings = annotated
    report = Report(result)
    if args.format == "json":
        text = report.to_json()
    elif args.format == "sarif":
        text = report.to_sarif()
    else:
        text = report.to_markdown()
    if args.out == "-":
        sys.stdout.write(text + "\n")
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        for f in result.findings:
            if f.severity.rank >= threshold:
                return 2
    return 0


def cmd_list_checks(args) -> int:
    from .checks import CheckRegistry
    for c in CheckRegistry.all():
        sys.stdout.write(f"{c.name}\t{c.__class__.__name__}\n")
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "list-checks":
        return cmd_list_checks(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
